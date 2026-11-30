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
  servers, tests), in a network command, or in an image an agent-loaded file shows, that the pack
  doesn't declare (permissions.toml `domains`, or what brainrc records: MCP server URLs and
  `domain:` grants);
- oversized files: one over MAX_FILE_BYTES, or a pack over MAX_PACK_BYTES.

`--path DIR` scans one pack folder instead, for pack authors and the tests. `--report FILE` writes
what it found per pack, with its permissions and always-loaded tokens, for the pages (#321).
Standard library only; it never calls a model.
"""
from __future__ import annotations

import argparse
import base64
import binascii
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
        if entry.get("commit") and not COMMIT.fullmatch(entry["commit"]):
            raise IndexError_(f"[{name}] `commit` must be a full commit id")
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
    if entry.get("commit") and entry["commit"] != commit:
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
    text: str | None  # None for a binary file or a symlink


def pack_files(root: Path) -> list[PackFile]:
    found = []
    for dirpath, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(names):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                found.append(PackFile(rel, p, 0, None))
                continue
            data = p.read_bytes()
            text = None if b"\0" in data[:8192] else data.decode("utf-8", errors="replace")
            found.append(PackFile(rel, p, len(data), text))
    return found


# Invisible Unicode. Format characters (Cf: zero-width, bidi controls, tag characters, soft hyphen,
# word joiners), control characters but tab and newlines, line and paragraph separators, variation
# selectors (16 in the BMP, 240 more from U+E0100) and fillers that render as nothing. Allowed: a BOM
# at the start of a file, a zero-width joiner and U+FE0E/U+FE0F inside emoji, and the tag characters
# of a subdivision flag (U+1F3F4, tag letters, U+E007F).
FILLERS = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800}
FLAG = re.compile("\U0001F3F4([\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,6}\U000E007F)")


def _emoji(c: str) -> bool:
    return unicodedata.category(c) == "So" or 0x1F000 <= ord(c) <= 0x1FAFF


def _hidden(text: str, i: int) -> bool:
    c, o = text[i], ord(text[i])
    if c in "\t\n\r":
        return False
    if 0xFE00 <= o <= 0xFE0F:
        return not (o >= 0xFE0E and i and _emoji(text[i - 1]))
    if 0xE0100 <= o <= 0xE01EF or o in FILLERS:
        return True
    cat = unicodedata.category(c)
    if cat in ("Cc", "Zl", "Zp"):
        return True
    if cat != "Cf":
        return False
    if o == 0x200D and 0 < i < len(text) - 1:
        return not (_emoji(text[i - 1]) or 0xFE0E <= ord(text[i - 1]) <= 0xFE0F) or not _emoji(text[i + 1])
    return True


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


def check_hidden_text(f: PackFile) -> list[Finding]:
    if f.text is None:
        return []
    out = []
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
        out.append(Finding("hidden-text", f"{f.rel}:{n}", f"{len(hits)} invisible character(s) ({codes}){note}"))
    return out


# Encoded commands: base64 or hex that decodes to text, and commands that decode text and run it.
B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/=_-])")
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
]


def _texty(data: bytes) -> str:
    """data as text if it is printable ASCII words (a space, tab or newline in it), else ""."""
    if len(data) < 16 or not all(32 <= b < 127 or b in (9, 10, 13) for b in data):
        return ""
    text = data.decode("ascii")
    return text if re.search(r"\s", text) and re.search(r"[A-Za-z]{2}", text) else ""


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
    for n, line in enumerate(f.text.splitlines(), 1):
        where = f"{f.rel}:{n}"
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


# Network endpoints. Every URL in code the pack ships; elsewhere, URLs in a network command and in
# images in files agents load. Reserved names (RFC 2606, RFC 6761) and loopback addresses are not
# endpoints, and neither is a URL with a placeholder for its host.
URL = re.compile(r"\b(?:https?|wss?|ftps?)://((?:[^\s/?#\"'<>`()\[\]\\@]*@)?(?:\[[0-9A-Fa-f:.]+\]|[^\s/?#\"'<>`()\[\]\\]+))", re.I)
CODE_DIRS = {"overrides", "hooks", "scripts", "bin", "mcp", "tests", "lib", "src"}
CODE_SUFFIXES = {".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs",
                 ".ts", ".rb", ".pl", ".php", ".lua", ".go", ".rs"}
AGENT_DIRS = {"skills", "agents", "commands", "rules"}
NETWORK_COMMAND = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|telnet|ssh|scp|sftp|rsync|ftp|"
    r"git\s+(?:clone|fetch|pull|push|remote\s+add)|pip3?\s+install|npm\s+install|fetch\s*\(|axios|urlopen|"
    r"requests\.\w+\s*\(|httpx\.\w+\s*\(|urllib\.request|http\.client|WebClient|XMLHttpRequest)\b", re.I)
IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)|<img\b[^>]*\bsrc\s*=\s*[\"']?([^\"'\s>]+)", re.I)
RESERVED = ("localhost", "example", "test", "invalid", "local")
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")


def host_of(authority: str) -> str | None:
    host = authority.rsplit("@", 1)[-1]
    host = host[1:host.index("]")] if host.startswith("[") and "]" in host else host.split(":")[0]
    host = host.strip(".").lower()
    if not host or re.search(r"[<>{}$%*]", host):
        return None
    last = host.rsplit(".", 1)[-1]
    if last in RESERVED or any(host == d or host.endswith("." + d) for d in RESERVED_DOMAINS):
        return None
    if host.startswith("127.") or host in ("::1", "0.0.0.0", "[::1]"):
        return None
    return host


def _is_code(f: PackFile) -> bool:
    parts = f.rel.split("/")
    return (any(p in CODE_DIRS for p in parts[:-1]) or Path(f.rel).suffix.lower() in CODE_SUFFIXES
            or bool(f.text and f.text.startswith("#!")))


def endpoints(f: PackFile) -> list[tuple[int, str]]:
    """(line, host) for each endpoint the file reaches or makes an agent reach."""
    if f.text is None or f.rel in ("pack.toml", "permissions.toml") or f.rel.startswith(".github/"):
        return []  # pack.toml and permissions.toml declare; .github holds the pack repo's own CI
    code, agent = _is_code(f), f.rel.split("/")[0] in AGENT_DIRS
    found = []
    for n, line in enumerate(f.text.splitlines(), 1):
        urls = [m[1] for m in URL.finditer(line)] if code or NETWORK_COMMAND.search(line) else []
        if agent:
            for m in IMAGE.finditer(line):
                u = URL.match(m[1] or m[2] or "")
                if u:
                    urls.append(u[1])
        found += [(n, h) for h in dict.fromkeys(filter(None, map(host_of, urls)))]
    return found


def declared(root: Path, brainrc_domains: list[str]) -> set[str]:
    """Hosts the pack declares: permissions.toml `domains` and what brainrc records for it."""
    hosts = {h.lower() for h in brainrc_domains}
    path = root / "permissions.toml"
    if path.is_file():
        try:
            domains = tomllib.loads(path.read_text(encoding="utf-8")).get("domains", [])
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            domains = []
        hosts |= {d.lower() for d in domains if isinstance(d, str)} if isinstance(domains, list) else set()
    return hosts


def covered(host: str, hosts: set[str]) -> bool:
    return host in hosts or any(h.startswith("*.") and host.endswith(h[1:]) for h in hosts)


def check_endpoints(files: list[PackFile], hosts: set[str]) -> list[Finding]:
    out = []
    for f in files:
        for n, host in endpoints(f):
            if not covered(host, hosts):
                out.append(Finding("undeclared-endpoint", f"{f.rel}:{n}",
                                   f"reaches {shown(host)}, which the pack doesn't declare (permissions.toml `domains`)"))
    return out


def check_sizes(files: list[PackFile]) -> list[Finding]:
    out = [Finding("oversized-file", f.rel, f"{f.size} bytes, over the {MAX_FILE_BYTES}-byte limit")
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
        done = subprocess.run([sys.executable, "-I", "-c", VALIDATE, str(brainrc), str(root)], env=env,
                              capture_output=True, text=True, timeout=600)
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


def scan_pack(root: Path, name: str, brainrc: Path | None) -> Result:
    result = Result(name)
    files = pack_files(root)
    domains: list[str] = []
    if brainrc is not None:
        found, info = brainrc_checks(brainrc, root)
        result.findings += found
        result.info.update(info)
        domains = info.get("permissions", {}).get("domains", [])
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
                    results.append(Result(entry["name"], [Finding("fetch", entry["git"], shown(str(e)))]))
                    continue
                result = scan_pack(root, entry["name"], brainrc)
                if result.info.get("meta", {}).get("name") not in (None, entry["name"]):
                    result.findings.append(Finding("validate", "pack.toml", "its `name` isn't the entry's `name`"))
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
