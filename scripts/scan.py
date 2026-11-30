#!/usr/bin/env python3
"""The index's publish scanner (brainrc#320): CI runs it on every change to packs.json.

For each pack entry a change adds or changes (or every entry, with --all), it fetches the pack at its
release tag and fails on:

- what `brainrc validate --pack` reports, from a brainrc checkout (--brainrc), the way `brainrc add`
  validates a staged pack: the pack's own tests and validator don't run, since its code isn't trusted;
- hidden text: invisible Unicode (zero-width and bidi controls, tag characters, variation selectors
  used to smuggle bytes, other control and filler characters);
- encoded commands: base64 or hex that decodes to text, and commands that decode text and run it;
- undeclared network endpoints: a URL host in code the pack ships (scripts, hooks, overrides, MCP
  servers, tests), in a network command, or in any URL an agent-loaded file holds, that the pack
  doesn't declare (permissions.toml `domains`, pack.toml `[extensions.index] endpoints`, or what
  brainrc records: MCP server URLs and `domain:` grants);
- oversized files: one over MAX_FILE_BYTES, or a pack over MAX_PACK_BYTES.

`--path DIR` scans one pack folder instead, for pack authors and the tests. `--report FILE` writes
what it found per pack, with its permissions and always-loaded tokens, for the pages (#321).
Standard library only; it never calls a model.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 256 * 1024
MAX_PACK_BYTES = 2 * 1024 * 1024
INDEX_VERSION = 1
PROTOCOLS = ("https",)  # what `git` may fetch over; the test suite adds file

# ---------- packs.json (the format brainrc/index.py reads, docs/packs/pack-index.md) ----------

NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*")
TAG = re.compile(r"[A-Za-z0-9._+/-]+")
COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
TIERS = ("official", "verified", "community")


class IndexError_(Exception):
    pass


def load_index(path: Path) -> list[dict]:
    """packs.json's entries, checked as brainrc's index loader checks them. Raises IndexError_."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise IndexError_(f"{path.name} isn't readable JSON: {e}") from None
    if not isinstance(data, dict) or data.get("version") != INDEX_VERSION or not isinstance(data.get("packs"), list):
        raise IndexError_(f"{path.name} must be an object with `version` {INDEX_VERSION} and a `packs` list")
    seen, entries = set(), []
    for n, entry in enumerate(data["packs"]):
        where = f"packs[{n}]"
        if not isinstance(entry, dict):
            raise IndexError_(f"{where} isn't an object")
        for key in ("name", "git", "tag"):
            if not isinstance(entry.get(key), str) or not entry[key]:
                raise IndexError_(f"{where}: `{key}` is required and must be a string")
        for key in ("id", "description", "subdir", "commit", "requires_api", "tier", "signer", "bundle"):
            if key in entry and not isinstance(entry[key], str):
                raise IndexError_(f"{where}: `{key}` must be a string")
        name = entry["name"]
        if not NAME.fullmatch(name):
            raise IndexError_(f"{where}: `{shown(name)}` isn't a pack name (lowercase words and hyphens)")
        if entry.get("id") and not ID.fullmatch(entry["id"]):
            raise IndexError_(f"[{name}] `id` must be <owner>/<pack>")
        if not TAG.fullmatch(entry["tag"]) or entry["tag"].startswith("-"):
            raise IndexError_(f"[{name}] `tag` may hold only letters, digits and . _ + / -")
        if not COMMIT.fullmatch(entry.get("commit", "")):
            # brainrc takes an entry without one; this index doesn't, so a tag moved after the scan is refused
            raise IndexError_(f"[{name}] `commit` is required: the full commit id the tag points to")
        if not re.fullmatch(r"[^\s-]\S*", entry["git"]):
            raise IndexError_(f"[{name}] `git` must be one word that doesn't start with '-'")
        if entry.get("tier", "community") not in TIERS:
            raise IndexError_(f"[{name}] `tier` must be one of {', '.join(TIERS)}")
        sub = entry.get("subdir", "")
        if sub and (sub.startswith(("/", "\\")) or ".." in re.split(r"[/\\]", sub) or ":" in sub):
            raise IndexError_(f"[{name}] `subdir` must be a relative path inside the repo")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for k in ("git", "tag", "subdir") for c in entry.get(k, "")):
            raise IndexError_(f"[{name}] `git`, `tag` and `subdir` can't hold control characters")
        for label in {name, entry.get("id", "")} - {""}:
            if label in seen:
                raise IndexError_(f"{path.name} lists `{label}` twice")
            seen.add(label)
        entries.append(entry)
    return entries


def to_scan(entries: list[dict], base: list[dict] | None) -> list[dict]:
    """Entries a change adds or changes; every entry when there's no base."""
    if base is None:
        return entries
    before = {e["name"]: e for e in base}
    return [e for e in entries if before.get(e["name"]) != e]


def shown(text: str) -> str:
    """Text from a pack or the index, safe to print: control and invisible characters as `?`."""
    return "".join("?" if unicodedata.category(c) in ("Cc", "Cf", "Co", "Cs", "Zl", "Zp") else c for c in text)


# ---------- fetching ----------

def git(*args: str, cwd: Path | None = None) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_LFS_SKIP_SMUDGE": "1"}
    safe = ["-c", "protocol.allow=never", *[a for p in PROTOCOLS for a in ("-c", f"protocol.{p}.allow=always")],
            "-c", "core.hooksPath=/dev/null",
            "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false"]
    done = subprocess.run(["git", *safe, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=300)
    if done.returncode:
        raise IndexError_((done.stderr or done.stdout).strip().splitlines()[-1] if (done.stderr or done.stdout).strip()
                          else f"git {args[0]} failed")
    return done.stdout.strip()


def fetch(entry: dict, dest: Path) -> Path:
    """Fetch the entry's tag (only a tag) into dest; the pack's root. Raises IndexError_."""
    url, tag = entry["git"], entry["tag"]
    if not url.startswith(tuple(f"{p}://" for p in PROTOCOLS)):
        raise IndexError_(f"`git` must be an https:// URL, not `{shown(url)}`")
    git("init", "-q", str(dest))
    git("fetch", "-q", "--depth", "1", "--no-tags", "--", url, f"+refs/tags/{tag}:refs/tags/{tag}", cwd=dest)
    commit = git("rev-parse", f"refs/tags/{tag}^{{commit}}", cwd=dest)
    if entry["commit"] != commit:
        raise IndexError_(f"tag {tag} is at {commit}, not the `commit` the index records ({entry['commit']})")
    git("-c", "advice.detachedHead=false", "checkout", "-q", commit, cwd=dest)
    root = (dest / entry.get("subdir", "")).resolve()
    if not root.is_relative_to(dest.resolve()) or not (root / "pack.toml").is_file():
        raise IndexError_(f"no pack.toml in `{shown(entry.get('subdir', '') or '.')}` at {tag}")
    entry["_commit"] = commit
    return root


# ---------- findings ----------

@dataclass
class Finding:
    check: str
    where: str
    message: str

    def __str__(self) -> str:
        return f"{self.where}: {self.check}: {self.message}"


@dataclass
class PackFile:
    rel: str
    path: Path
    size: int
    text: str | None  # None for an image, font or archive, and for a symlink
    link: str = ""    # a symlink's target, as written


# The only files a pack may ship that aren't text. Anything else is scanned as text, NUL bytes and all.
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf", ".woff", ".woff2", ".ttf",
                   ".otf", ".zip", ".gz", ".tgz"}


def pack_files(root: Path) -> list[PackFile]:
    found = []
    for dirpath, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted([*names, *(d for d in dirs if (Path(dirpath) / d).is_symlink())]):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                found.append(PackFile(rel, p, 0, None, os.readlink(p)))
                continue
            data = p.read_bytes()
            text = None if p.suffix.lower() in BINARY_SUFFIXES else data.decode("utf-8", errors="replace")
            found.append(PackFile(rel, p, len(data), text))
    return found


def check_files(root: Path, files: list[PackFile]) -> list[Finding]:
    """Symlinks that leave the pack (what they point at goes unscanned but brainrc links it), text
    files with NUL bytes (UTF-16, or text hidden behind one), and hidden characters in file names."""
    out = []
    inside = root.resolve()
    for f in files:
        if f.link:
            target = (f.path.parent / f.link).resolve()
            if not target.is_relative_to(inside) or not target.exists():
                out.append(Finding("symlink", shown(f.rel), f"points outside the pack ({shown(f.link)})"
                                   if target.exists() else f"points at nothing ({shown(f.link)})"))
        elif f.text is not None and "\0" in f.text:
            out.append(Finding("hidden-text", shown(f.rel), "a NUL byte in a text file (UTF-16 or hidden content); "
                               "packs ship UTF-8 text, images and fonts"))
        if any(unicodedata.category(c) in ("Cc", "Cf", "Cn", "Co", "Zl", "Zp") for c in f.rel):
            out.append(Finding("hidden-text", shown(f.rel), "the file name holds invisible or control characters"))
    return out


# Invisible Unicode. Format characters (Cf: zero-width, bidi controls, tag characters, soft hyphen,
# word joiners), control characters but tab and newlines, line and paragraph separators, variation
# selectors (16 in the BMP, 240 more from U+E0100) and fillers that render as nothing. Allowed: a BOM
# at the start of a file, a zero-width joiner and U+FE0E/U+FE0F inside emoji, and the tag characters
# of a subdivision flag (U+1F3F4, tag letters, U+E007F).
FILLERS = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x034F, 0x180B, 0x180C, 0x180D, 0x180F, 0x17B4, 0x17B5}
FLAG = re.compile("\U0001F3F4([\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,6}\U000E007F)")


def _emoji(c: str) -> bool:
    return unicodedata.category(c) == "So" or 0x1F000 <= ord(c) <= 0x1FAFF


def _hidden(text: str, i: int) -> bool:
    c, o = text[i], ord(text[i])
    if c in "\t\n\r":
        return False
    if 0xFE00 <= o <= 0xFE0F:
        keycap = i and text[i - 1] in "0123456789#*" and text[i + 1:i + 2] == "\u20e3"
        return not (o >= 0xFE0E and i and (_emoji(text[i - 1]) or keycap))
    if 0xE0100 <= o <= 0xE01EF or o in FILLERS:
        return True
    cat = unicodedata.category(c)
    if cat in ("Cc", "Zl", "Zp"):
        return True
    if cat != "Cf":
        return False
    if o in (0x200C, 0x200D) and 0 < i < len(text) - 1 and _script(text[i - 1]) and _script(text[i + 1]):
        return False  # joiners Arabic, Persian and Indic scripts write words with
    if o == 0x200D and 0 < i < len(text) - 1:
        return not (_emoji(text[i - 1]) or 0xFE0E <= ord(text[i - 1]) <= 0xFE0F) or not _emoji(text[i + 1])
    return True


def _script(c: str) -> bool:
    """A letter or mark of a script past Greek, where zero-width joiners shape words."""
    return ord(c) >= 0x0590 and unicodedata.category(c)[0] in "LM"


def _decode_hidden(run: str) -> str:
    """What a run of tag characters or variation selectors spells, if it spells printable text."""
    tags = "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)
    if len(tags) >= 3:
        return tags
    data = bytes([ord(c) - 0xFE00 for c in run if 0xFE00 <= ord(c) <= 0xFE0F]
                 + [ord(c) - 0xE0100 + 16 for c in run if 0xE0100 <= ord(c) <= 0xE01EF])
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return decoded if len(decoded) >= 3 and decoded.isprintable() else ""


HTML_COMMENT = re.compile(r"<!--")


def _loads_directly(rel: str) -> bool:
    """A file an agent loads as it is: a skill's SKILL.md, an agent, a command or a rule."""
    parts = rel.split("/")
    return (len(parts) == 3 and parts[0] == "skills" and parts[2] == "SKILL.md") or (
        len(parts) == 2 and parts[0] in ("agents", "commands", "rules") and rel.endswith(".md"))


def check_hidden_text(f: PackFile) -> list[Finding]:
    if f.text is None or "\0" in f.text:
        return []  # a NUL byte: check_files reports the file once
    out = []
    if _loads_directly(f.rel):
        out += [Finding("hidden-text", f"{shown(f.rel)}:{n}", "an HTML comment, which agents read and GitHub doesn't show")
                for n, line in enumerate(f.text.split("\n"), 1) if HTML_COMMENT.search(line)]
    for n, line in enumerate(f.text.split("\n"), 1):
        allowed = {i for m in FLAG.finditer(line) for i in range(m.start(1), m.end(1))}
        if n == 1 and line.startswith("\ufeff"):
            allowed.add(0)  # a byte order mark
        hits = [i for i in range(len(line)) if i not in allowed and _hidden(line, i)]
        if not hits:
            continue
        run = "".join(line[i] for i in hits)
        codes = ", ".join(sorted({f"U+{ord(c):04X}" for c in run})[:5])
        spelled = _decode_hidden(run)
        note = f"; they spell {shown(spelled)[:80]!r}" if spelled else ""
        out.append(Finding("hidden-text", f"{shown(f.rel)}:{n}", f"{len(hits)} invisible character(s) ({codes}){note}"))
    return out


# Encoded commands: base64 or hex that decodes to text, and commands that decode text and run it.
B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
HEX_ESCAPES = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}|(?:\\u00[0-9A-Fa-f]{2}){8,}")
HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
SHELLS = r"(?:sudo\s+)?(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|perl|ruby|node|php|iex|invoke-expression|pwsh|powershell)\b"
RUNS_DECODED = [
    re.compile(r"base64\s+(?:-\w*d\w*|--decode)\b.*?\|\s*" + SHELLS, re.I),
    re.compile(r"\b(?:xxd\s+-r|openssl\s+(?:base64|enc)\s+-d|uudecode)\b.*?\|\s*" + SHELLS, re.I),
    re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b.*?\s-(?:e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{8,}", re.I),
    re.compile(r"FromBase64String\s*\(", re.I),
    re.compile(r"\b(?:eval|exec|Function|system|popen)\s*\(\s*(?:atob|Buffer\.from|base64\.\w*decode|codecs\.decode"
               r"|bytes\.fromhex|binascii\.\w+|unescape|decodeURIComponent|zlib\.decompress|__import__)", re.I),
    re.compile(r"\beval\s+[\"']?\$\((?:[^)]*\b(?:base64|xxd|openssl)\b)", re.I),
    re.compile(r"\bString\.fromCharCode\s*\(\s*\d+(?:\s*,\s*\d+){7,}"),
    # a shell handed a command or process substitution that decodes: bash -c "$(base64 -d <<<X)", sh <(...)
    re.compile(r"(?:\b" + SHELLS + r"|\bsource\b|(?:^|[;&|]\s*)\.)[^|;&]*?(?:\$\(|<\(|`)[^)`]*"
               r"\b(?:base64\s+(?:-\w*d\w*|--decode)|xxd\s+-r|openssl\s+(?:base64|enc)\s+-d)", re.I),
]


def logical_lines(text: str) -> list[tuple[int, str]]:
    """(first line number, line) with backslash continuations joined, as a shell reads them."""
    out, start, parts = [], 0, []
    for n, line in enumerate(text.splitlines(), 1):
        if not parts:
            start = n
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        out.append((start, " ".join([*parts, line])))
        parts = []
    if parts:
        out.append((start, " ".join(parts)))
    return out


def _texty(data: bytes) -> str:
    """data as text if it decodes to printable UTF-8 with words or shell punctuation in it, else ""."""
    if data[:2] == b"\x1f\x8b" and len(data) >= 12:
        return "(gzip-compressed data)"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if len(text) < 12 or not all(c.isprintable() or c in "\t\n\r" for c in text):
        return ""
    letters = sum(c.isalpha() for c in text)
    return text if letters >= 3 and re.search(r"[\s|;&$/<>(){}=]", text) else ""


def _b64(token: str) -> bytes:
    raw = token.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
    except (binascii.Error, ValueError):
        return b""


def check_encoded(f: PackFile) -> list[Finding]:
    if f.text is None:
        return []
    out = []
    for n, line in logical_lines(f.text):
        where = f"{shown(f.rel)}:{n}"
        if any(p.search(line) for p in RUNS_DECODED):
            out.append(Finding("encoded-command", where, "decodes text and runs it"))
            continue
        for m in B64.finditer(line):
            text = _texty(_b64(m[0]))
            if text:
                out.append(Finding("encoded-command", where, f"base64 that decodes to text: {shown(text)[:60]!r}"))
                break
        else:
            for m in [*HEX_ESCAPES.finditer(line), *HEX_RUN.finditer(line)]:
                digits = re.sub(r"\\x|\\u00", "", m[0])
                try:
                    text = _texty(bytes.fromhex(digits))
                except ValueError:
                    text = ""
                if text:
                    out.append(Finding("encoded-command", where, f"hex that decodes to text: {shown(text)[:60]!r}"))
                    break
    return out


# Network endpoints. Every URL in code the pack ships and in the files agents load (skills, agents,
# commands, rules); elsewhere, such as a README, the URLs in a network command. In those, also a bare
# host a network command is given (curl acme.dev, ssh git@acme.dev), a quoted host on a line that opens
# a connection in code, and a protocol-relative image or link (//acme.dev/p.png). Reserved names
# (RFC 2606, RFC 6761), loopback addresses and a host that is only a placeholder (<host>, ${HOST})
# are not endpoints. It reads text, so it can't see a host a program builds at run time.
URL = re.compile(r"\b(?:https?|wss?|ftps?)://((?:[^\s/?#\"'<>`()\[\]\\@]*@)?(?:\[[0-9A-Fa-f:.]+\]|[^\s/?#\"'<>`()\[\]\\]+))", re.I)
RELATIVE_URL = re.compile(r"(?:\]\(\s*<?|\b(?:src|href)\s*=\s*[\"']?)//([^\s/?#\"'<>`()\[\]\\]+)", re.I)
CODE_DIRS = {"overrides", "hooks", "scripts", "bin", "mcp", "tests", "lib", "src"}
CODE_SUFFIXES = {".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs",
                 ".ts", ".rb", ".pl", ".php", ".lua", ".go", ".rs"}
AGENT_DIRS = {"skills", "agents", "commands", "rules"}
NETWORK_COMMAND = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|"
    r"ftp|git\s+(?:clone|fetch|pull|push|remote\s+add)|pip3?\s+install|npm\s+install|fetch\s*\(|axios|urlopen|"
    r"requests\.\w+\s*\(|httpx\.\w+\s*\(|urllib\.request|http\.client|HTTPS?Connection|WebClient|XMLHttpRequest|"
    r"socket|create_connection|getaddrinfo|gethostbyname|connect\s*\()", re.I)
# A network tool's arguments, up to the next shell separator, and a host among them: dotted labels
# ending in a letters-only label that isn't a file type.
TOOL_ARGS = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|iwr|irm|"
                       r"Invoke-WebRequest|Invoke-RestMethod)\b([^|;&`]*)", re.I)
BARE_HOST = re.compile(r"(?<![\w./@:-])(?:[\w.+-]+@)?((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})(?::\d+)?(?![\w.-]*[\w-]\(|[\w-])")
QUOTED_HOST = re.compile(r"[\"']((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})[\"']")
FILE_TYPES = {"json", "txt", "sh", "py", "md", "tar", "gz", "tgz", "zip", "yaml", "yml", "toml", "html", "htm", "js",
              "ts", "css", "csv", "log", "pem", "key", "crt", "cer", "b64", "bin", "png", "jpg", "svg", "xml", "ini",
              "cfg", "conf", "env", "lock", "tf", "tfvars", "go", "rs", "rb", "pl", "ps1", "exe", "dll", "so", "deb",
              "rpm", "whl", "out", "pub", "sig", "asc", "gpg", "local", "sql", "db", "pid", "sock", "pdf", "mod", "sum"}
RESERVED = ("localhost", "example", "test", "invalid")
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
PLACEHOLDER = re.compile(r"<[^<>]+>|\$\{?\w+\}?|\{\{?\s*[\w.]+\s*\}?\}|%\w+%|\*|\.\.\.")


def host_of(authority: str) -> str | None:
    """The host an authority names, or None when it is no endpoint (reserved, loopback, placeholder)."""
    host = authority.rsplit("@", 1)[-1]
    host = host[1:host.index("]")] if host.startswith("[") and "]" in host else host.split(":")[0]
    host = host.strip(".").lower()
    if not host or PLACEHOLDER.fullmatch(host):
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return None if ip.is_loopback or ip.is_unspecified else host
    last = host.rsplit(".", 1)[-1]
    if "." not in host or not re.fullmatch(r"[a-z0-9.-]+", host) or not re.fullmatch(r"[a-z]{2,}|xn--[a-z0-9-]+", last):
        return None  # not a public host name: one label (`https://x`), a version, a variable
    if host == "localhost" or last in RESERVED or any(host == d or host.endswith("." + d) for d in RESERVED_DOMAINS):
        return None
    return host


def _is_code(f: PackFile) -> bool:
    parts = f.rel.split("/")
    return (any(p in CODE_DIRS for p in parts[:-1]) or Path(f.rel).suffix.lower() in CODE_SUFFIXES
            or bool(f.text and f.text.startswith("#!")))


def _bare_hosts(line: str) -> list[str]:
    args = " ".join(m[1] for m in TOOL_ARGS.finditer(URL.sub(" ", line)))
    return [m[1] for m in BARE_HOST.finditer(args) if m[1].rsplit(".", 1)[-1].lower() not in FILE_TYPES]


def endpoints(f: PackFile) -> list[tuple[int, str]]:
    """(line, host) for each endpoint the file reaches or makes an agent reach."""
    if f.text is None or f.rel in ("pack.toml", "permissions.toml") or f.rel.startswith(".github/"):
        return []  # pack.toml and permissions.toml declare; .github holds the pack repo's own CI
    code, agent = _is_code(f), f.rel.split("/")[0] in AGENT_DIRS
    found = []
    for n, line in logical_lines(f.text):
        network = bool(NETWORK_COMMAND.search(line))
        hosts = [m[1] for m in URL.finditer(line)] if code or agent or network else []
        hosts += [m[1] for m in RELATIVE_URL.finditer(line)]
        if network:
            hosts += _bare_hosts(line)
            if code:
                hosts += [m[1] for m in QUOTED_HOST.finditer(line) if m[1].rsplit(".", 1)[-1].lower() not in FILE_TYPES]
        found += [(n, h) for h in dict.fromkeys(filter(None, map(host_of, hosts)))]
    return found


def declared(root: Path, brainrc_domains: list[str]) -> set[str]:
    """Hosts the pack declares: what brainrc records for it (MCP server URLs, `domain:` grants),
    permissions.toml `domains`, and pack.toml `[extensions.index] endpoints` for hosts it names without
    granting them, such as a docs site a skill links to."""
    hosts = {h.lower() for h in brainrc_domains}
    for name, read in (("permissions.toml", lambda d: d.get("domains")),
                       ("pack.toml", lambda d: ((d.get("extensions") or {}).get("index") or {}).get("endpoints"))):
        path = root / name
        try:
            value = read(tomllib.loads(path.read_text(encoding="utf-8"))) if path.is_file() else None
        except (tomllib.TOMLDecodeError, UnicodeDecodeError, AttributeError):
            value = None
        if isinstance(value, list):
            hosts |= {d.lower() for d in value if isinstance(d, str)}
    return hosts


def covered(host: str, hosts: set[str]) -> bool:
    return host in hosts or any(h.startswith("*.") and host.endswith(h[1:]) for h in hosts)


def check_endpoints(files: list[PackFile], hosts: set[str]) -> list[Finding]:
    out = []
    for f in files:
        for n, host in endpoints(f):
            if not covered(host, hosts):
                out.append(Finding("undeclared-endpoint", f"{shown(f.rel)}:{n}",
                                   f"reaches {shown(host)}, which the pack doesn't declare (pack.toml "
                                   "`[extensions.index] endpoints`, or permissions.toml `domains`)"))
    return out


def check_sizes(files: list[PackFile]) -> list[Finding]:
    out = [Finding("oversized-file", shown(f.rel), f"{f.size} bytes, over the {MAX_FILE_BYTES}-byte limit")
           for f in files if f.size > MAX_FILE_BYTES]
    total = sum(f.size for f in files)
    if total > MAX_PACK_BYTES:
        out.append(Finding("oversized-file", ".", f"the pack is {total} bytes, over the {MAX_PACK_BYTES}-byte limit"))
    return out


# ---------- brainrc's own checks ----------

VALIDATE = """
import io, json, sys, contextlib
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from brainrc.validate import cmd_validate
from brainrc.sources import load_pack
from brainrc import permissions, tokens
root = Path(sys.argv[2])
out = io.StringIO()
with contextlib.redirect_stdout(out):
    # A key no packs.toml has: the pack isn't trusted, so its tests and validator don't run.
    code = cmd_validate(str(root), key="index-scan")
src = load_pack(root, "index-scan")
perms = permissions.of_pack(src, permissions.user_items(src), True, True)
budget = src.meta.get("max_always_tokens")
print(json.dumps({"code": code, "output": out.getvalue(), "permissions": perms,
                  "always_tokens": tokens.always_tokens(src)[0],
                  "max_always_tokens": budget if isinstance(budget, (int, float)) and not isinstance(budget, bool) else None,
                  "meta": {k: src.meta.get(k) for k in ("name", "id", "description") if isinstance(src.meta.get(k), str)}}))
"""


def brainrc_checks(brainrc: Path, root: Path) -> tuple[list[Finding], dict]:
    with tempfile.TemporaryDirectory() as home:  # a settings home of its own, like the validate-pack action
        env = {**os.environ, "BRAINRC_HOME": home}
        try:
            done = subprocess.run([sys.executable, "-I", "-c", VALIDATE, str(brainrc), str(root)], env=env,
                                  capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            return [Finding("validate", "brainrc", "brainrc validate --pack took over 10 minutes")], {}
    try:
        result = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        tail = (done.stderr or done.stdout).strip().splitlines()[-3:]
        return [Finding("validate", "pack.toml", "brainrc couldn't load the pack: " + shown(" ".join(tail)))], {}
    findings = [Finding("validate", "brainrc", shown(line[6:])) for line in result.pop("output").splitlines()
                if line.startswith("ERROR ")]
    if result.pop("code") and not findings:
        findings.append(Finding("validate", "brainrc", "brainrc validate --pack failed"))
    return findings, result


LOAD = """
import sys
sys.path.insert(0, sys.argv[1])
try:
    from brainrc import index
except ImportError:
    sys.exit(0)  # a brainrc before the pack index (#187): the checks above are all there is
from brainrc.config import ConfigError
try:
    index.load(sys.argv[2])
except ConfigError as e:
    print(e)
    sys.exit(1)
"""


def brainrc_load(brainrc: Path, index: Path) -> str | None:
    """Why brainrc's own index loader, the one `brainrc add` uses, refuses packs.json; None if it
    takes it or this brainrc predates it."""
    with tempfile.TemporaryDirectory() as home:
        done = subprocess.run([sys.executable, "-I", "-c", LOAD, str(brainrc), str(index.resolve())],
                              env={**os.environ, "BRAINRC_HOME": home}, capture_output=True, text=True, timeout=120)
    if done.returncode == 0:
        return None
    return shown((done.stdout or done.stderr).strip().splitlines()[-1] if (done.stdout or done.stderr).strip()
                 else "brainrc couldn't load it")


# ---------- one pack ----------

@dataclass
class Result:
    name: str
    findings: list[Finding] = field(default_factory=list)
    info: dict = field(default_factory=dict)


def toml_meta(root: Path) -> dict:
    """The pack's name and id from pack.toml, for a scan that runs without brainrc."""
    try:
        data = tomllib.loads((root / "pack.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return {}
    return {k: data[k] for k in ("name", "id") if isinstance(data.get(k), str)}


def scan_pack(root: Path, name: str, brainrc: Path | None) -> Result:
    result = Result(name)
    files = pack_files(root)
    domains: list[str] = []
    if brainrc is not None:
        found, info = brainrc_checks(brainrc, root)
        result.findings += found
        result.info.update(info)
        domains = info.get("permissions", {}).get("domains", [])
    result.findings += check_files(root, files)
    for f in files:
        result.findings += check_hidden_text(f) + check_encoded(f)
    result.findings += check_endpoints(files, declared(root, domains))
    result.findings += check_sizes(files)
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--index", default="packs.json", help="the packs.json to read (default: packs.json)")
    ap.add_argument("--base", help="packs.json before the change: scan only entries it adds or changes")
    ap.add_argument("--all", action="store_true", help="scan every entry")
    ap.add_argument("--path", help="scan this pack folder instead of the index")
    ap.add_argument("--brainrc", help="a brainrc checkout, for validate, permissions and tokens")
    ap.add_argument("--report", help="write what was found, per pack, to this JSON file")
    args = ap.parse_args(argv)
    brainrc = Path(args.brainrc).resolve() if args.brainrc else None
    results: list[Result] = []
    entries: list[dict] = []
    if args.path:
        root = Path(args.path).resolve()
        results.append(scan_pack(root, root.name, brainrc))
    else:
        try:
            entries = load_index(Path(args.index))
            base = None if args.all or not args.base or not Path(args.base).is_file() else load_index(Path(args.base))
        except IndexError_ as e:
            print(f"ERROR {args.index}: {e}")
            return 1
        problem = brainrc_load(brainrc, Path(args.index)) if brainrc else None
        if problem:
            print(f"ERROR {args.index}: {problem}")
            return 1
        for entry in to_scan(entries, base):
            with tempfile.TemporaryDirectory() as tmp:
                try:
                    root = fetch(entry, Path(tmp) / "clone")
                except (IndexError_, subprocess.TimeoutExpired) as e:
                    results.append(Result(entry["name"], [Finding("fetch", shown(entry["git"]), shown(str(e)))]))
                    continue
                result = scan_pack(root, entry["name"], brainrc)
                meta = result.info.get("meta") or toml_meta(root)
                if meta.get("name") not in (None, entry["name"]):
                    result.findings.append(Finding("validate", "pack.toml", "its `name` isn't the entry's `name`"))
                if entry.get("id") and meta.get("id") != entry["id"]:  # an entry may leave `id` out
                    result.findings.append(Finding("validate", "pack.toml", f"its `id` ({shown(meta.get('id', 'none'))}) "
                                                   f"isn't the entry's `id` ({shown(entry['id'])})"))
                result.info.update({k: entry[k] for k in ("id", "description", "tag", "tier") if k in entry})
                result.info["commit"] = entry.get("_commit", "")
                results.append(result)
    for r in results:
        for f in r.findings:
            print(f"ERROR {r.name}: {f}")
        print(f"{'FAILED' if r.findings else 'OK':6} {r.name} ({len(r.findings)} finding(s))")
    if not results:
        print("OK     nothing to scan (no entry added or changed)")
    if args.report:
        report = {"version": 1, "packs": [{"name": r.name, **r.info, "findings": [vars(f) for f in r.findings]}
                                          for r in results]}
        Path(args.report).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 1 if any(r.findings for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
