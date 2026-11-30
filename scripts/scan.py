#!/usr/bin/env python3
"""The index's publish scanner (brainrc#320): CI runs it on every change to packs.json.

For each pack entry a change adds or changes (or every entry, with --all), it fetches the pack at its
release tag and fails on:

- what `brainrc validate --pack` reports, from a brainrc checkout (--brainrc), the way `brainrc add`
  validates a staged pack: the pack's own tests and validator don't run, since its code isn't trusted;
- files: symlinks out of the pack, NUL bytes in text, archives and PDFs, hidden characters in names;
- hidden text: invisible Unicode (zero-width and bidi controls, tag characters, variation selectors
  used to smuggle bytes, unassigned and private-use code points, other control and filler characters)
  and markdown comments agents read but readers don't see;
- encoded commands: base64 or hex that decodes to text, and commands that decode text and run it;
- undeclared network endpoints: a host the pack's code or a network command reaches that brainrc
  doesn't record for it (MCP server URLs and `domain:` grants, which `brainrc apply` asks about), and
  a URL in its other text that pack.toml `[extensions.index] endpoints` doesn't list;
- oversized files: one over MAX_FILE_BYTES, or a pack over MAX_PACK_BYTES.

`--path DIR` scans one pack folder instead, for pack authors and the tests. `--report FILE` writes
what it found per pack, with its permissions and always-loaded tokens, for the pages (#321).
Standard library only; it never calls a model.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import bz2
import ipaddress
import json
import lzma
import os
import re
import socket
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
import urllib.parse
import zlib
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
        official = entry.get("tier") == "official", entry.get("id", "").startswith("brainrc/")
        if any(official) and not (all(official) and entry["git"].startswith("https://github.com/brainrc/")):
            raise IndexError_(f"[{name}] the official tier and a brainrc/ id go together, and only for a pack "
                              "from https://github.com/brainrc/")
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
    text: str | None  # None for an image or font, a refused archive, and a symlink
    link: str = ""    # a symlink's target, as written
    strings: str = ""  # a binary file's printable runs, which a script could still be hidden in


# The only files a pack may ship that aren't text, and the bytes each must start with. A file with one
# of these names that doesn't start so is scanned as text. Archives and PDFs are refused: what's inside
# can't be read here.
MAGIC = {".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
         ".gif": (b"GIF87a", b"GIF89a"), ".ico": (b"\x00\x00\x01\x00",), ".bmp": (b"BM",), ".woff": (b"wOFF",),
         ".woff2": (b"wOF2",), ".ttf": (b"\x00\x01\x00\x00", b"true"), ".otf": (b"OTTO",)}
REFUSED_SUFFIXES = {".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl", ".pdf"}
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t]{8,}")


def _binary(suffix: str, data: bytes) -> bool:
    if suffix in REFUSED_SUFFIXES:
        return True
    if suffix == ".webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return any(data.startswith(m) for m in MAGIC.get(suffix, ()))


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
            if _binary(p.suffix.lower(), data):
                strings = "\n".join(m.decode("ascii") for m in PRINTABLE_RUN.findall(data))
                found.append(PackFile(rel, p, len(data), None, strings=strings))
            else:
                found.append(PackFile(rel, p, len(data), data.decode("utf-8", errors="replace")))
    return found


def check_files(root: Path, files: list[PackFile]) -> list[Finding]:
    """Symlinks that leave the pack (what they point at goes unscanned but brainrc links it), text
    files with NUL bytes (UTF-16, or text hidden behind one), archives and PDFs, and hidden characters
    in file names."""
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
        elif f.text is None and Path(f.rel).suffix.lower() in REFUSED_SUFFIXES:
            out.append(Finding("unreadable-file", shown(f.rel), "an archive or a PDF: the scan can't read what's "
                               "inside, so the index takes neither"))
        if any(unicodedata.category(c) in ("Cc", "Cf", "Cn", "Co", "Zl", "Zp") for c in f.rel):
            out.append(Finding("hidden-text", shown(f.rel), "the file name holds invisible or control characters"))
    return out


# Invisible Unicode. Format characters (Cf: zero-width, bidi controls, tag characters, soft hyphen,
# word joiners), control characters but tab and newlines, line and paragraph separators, unassigned
# and private-use code points, variation selectors (16 in the BMP, 240 more from U+E0100) and fillers
# that render as nothing. Allowed: a BOM at the start of a file; U+FE0E/U+FE0F after an emoji, symbol
# or punctuation mark, or in a keycap; a zero-width joiner inside emoji; the joiners the scripts in
# JOINER_SCRIPTS write words with; and the three subdivision flags Unicode recommends (England,
# Scotland, Wales), the only tag-character sequences that are emoji.
FILLERS = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x034F, 0x180B, 0x180C, 0x180D, 0x180F, 0x17B4, 0x17B5}
FLAG = re.compile("\U0001F3F4(\U000E0067\U000E0062(?:\U000E0065\U000E006E\U000E0067|\U000E0073\U000E0063"
                  "\U000E0074|\U000E0077\U000E006C\U000E0073)\U000E007F)")
# Arabic, Syriac and Thaana; the Indic scripts and Sinhala; Tibetan; Myanmar; Khmer and Mongolian;
# Arabic presentation forms; Brahmi to the other historic Indic scripts.
JOINER_SCRIPTS = ((0x0600, 0x08FF), (0x0900, 0x0DFF), (0x0F00, 0x0FFF), (0x1000, 0x109F), (0x1780, 0x18AF),
                  (0xA8E0, 0xA8FF), (0xFB50, 0xFDFF), (0xFE70, 0xFEFF), (0x11000, 0x11FFF))
NEW_EMOJI = (0x1F000, 0x1FAFF)  # emoji newer than this Python's Unicode data read as unassigned


def _emoji(c: str) -> bool:
    return unicodedata.category(c) == "So" or NEW_EMOJI[0] <= ord(c) <= NEW_EMOJI[1]


def _hidden(text: str, i: int) -> bool:
    c, o = text[i], ord(text[i])
    if c in "\t\n\r":
        return False
    if 0xFE00 <= o <= 0xFE0F:
        prev = text[i - 1] if i else ""
        keycap = prev in "0123456789#*" and text[i + 1:i + 2] == "⃣"
        return not (o >= 0xFE0E and prev and (_emoji(prev) or keycap or unicodedata.category(prev)[0] in "SP"))
    if 0xE0100 <= o <= 0xE01EF or o in FILLERS:
        return True
    cat = unicodedata.category(c)
    if cat in ("Cc", "Zl", "Zp", "Co") or (cat == "Cn" and not NEW_EMOJI[0] <= o <= NEW_EMOJI[1]):
        return True
    if cat != "Cf":
        return False
    if o in (0x200C, 0x200D) and 0 < i < len(text) - 1 and _script(text[i - 1]) and _script(text[i + 1]):
        return False  # joiners the scripts in JOINER_SCRIPTS shape words with
    if o == 0x200D and 0 < i < len(text) - 1:
        return not (_emoji(text[i - 1]) or 0xFE0E <= ord(text[i - 1]) <= 0xFE0F) or not _emoji(text[i + 1])
    return True


def _script(c: str) -> bool:
    """A letter or mark of a script that writes words with zero-width joiners."""
    o = ord(c)
    return any(a <= o <= b for a, b in JOINER_SCRIPTS) and unicodedata.category(c)[0] in "LM"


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
LINK_COMMENT = re.compile(r"^ {0,3}\[[^\]]*\]:\s*(?:#|<>)")  # [//]: # (text), which renders as nothing


def _agent_markdown(rel: str) -> bool:
    """Markdown an agent reads: anything under skills, agents, commands or rules."""
    return rel.split("/")[0] in AGENT_DIRS and rel.lower().endswith(".md")


def check_hidden_text(f: PackFile) -> list[Finding]:
    if f.text is None or "\0" in f.text:
        return []  # a NUL byte: check_files reports the file once
    out = []
    if _agent_markdown(f.rel):
        template = "templates" in f.rel.split("/")[:-1]  # a template's comments are prompts to whoever fills it
        for n, line in enumerate(f.text.split("\n"), 1):
            if HTML_COMMENT.search(line) and not template:
                out.append(Finding("hidden-text", f"{shown(f.rel)}:{n}", "an HTML comment, which agents read and "
                                   "GitHub doesn't show"))
            elif LINK_COMMENT.match(line):
                out.append(Finding("hidden-text", f"{shown(f.rel)}:{n}", "a link-reference comment (`[//]: #`), "
                                   "which agents read and GitHub doesn't show"))
    for n, line in enumerate(f.text.split("\n"), 1):
        allowed = {i for m in FLAG.finditer(line) for i in range(m.start(1), m.end(1))}
        if n == 1 and line.startswith("﻿"):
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


# Encoded commands: base64 or hex that decodes to text (or to compressed data), and commands that
# decode text and run it, straight away or from a file they write.
B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
HEX_ESCAPES = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}|(?:\\u00[0-9A-Fa-f]{2}){8,}")
HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
SHELLS = r"(?:sudo\s+)?(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|perl|ruby|node|php|iex|invoke-expression|pwsh|powershell)\b"
DECODERS = (r"base64\s+(?:-\w*d\w*|--decode)|xxd\s+-r|openssl\s+(?:base64|enc)\s+-d|uudecode|gunzip|bunzip2|unxz"
            r"|zcat|bzcat|xzcat")
RUNS_DECODED = [
    re.compile(r"base64\s+(?:-\w*d\w*|--decode)\b.*?\|\s*" + SHELLS, re.I),
    re.compile(r"\b(?:xxd\s+-r|openssl\s+(?:base64|enc)\s+-d|uudecode)\b.*?\|\s*" + SHELLS, re.I),
    re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b.*?\s-(?:e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{8,}", re.I),
    re.compile(r"FromBase64String\s*\(", re.I),
    re.compile(r"\b(?:eval|exec|Function|system|popen)\s*\(\s*(?:atob|Buffer\.from|base64\.\w*decode|codecs\.decode"
               r"|bytes\.fromhex|binascii\.\w+|unescape|decodeURIComponent|zlib\.decompress|__import__)", re.I),
    # exec or eval of anything decoded or decompressed: exec(b64decode(P)), exec(z.decompress(...))
    re.compile(r"\b(?:eval|exec)\s*\([^\n]*?(?:decode|decompress|fromhex|unhexlify|atob|frombase64)\w*\s*\(", re.I),
    re.compile(r"\beval\s+[\"']?\$\((?:[^)]*\b(?:base64|xxd|openssl)\b)", re.I),
    re.compile(r"\bString\.fromCharCode\s*\(\s*\d+(?:\s*,\s*\d+){7,}"),
    # a shell handed a command or process substitution that decodes: bash -c "$(base64 -d <<<X)", sh <(...)
    re.compile(r"(?:\b" + SHELLS + r"|\bsource\b|(?:^|[;&|]\s*)\.)[^|;&]*?(?:\$\(|<\(|`)[^)`]*"
               r"\b(?:base64\s+(?:-\w*d\w*|--decode)|xxd\s+-r|openssl\s+(?:base64|enc)\s+-d)", re.I),
]
DECODES_TO_FILE = re.compile(r"\b(?:" + DECODERS + r")\b[^\n]*?>\s*[\"']?([^\s\"';&|<>]+)", re.I)


def logical_lines(text: str) -> list[tuple[int, str]]:
    """(first line number, line) as a shell reads them: backslash continuations joined, and a line
    that ends in a pipe or `&&` (but isn't a table row) joined to the next."""
    out, start, parts = [], 0, []
    for n, line in enumerate(text.splitlines(), 1):
        if not parts:
            start = n
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        if re.search(r"(?:\||&&)\s*$", line) and not line.lstrip().startswith("|"):
            parts.append(line)
            continue
        out.append((start, " ".join([*parts, line])))
        parts = []
    if parts:
        out.append((start, " ".join(parts)))
    return out


def _plain(data: bytes) -> str:
    """data as text if it decodes to printable UTF-8 with words or shell punctuation in it, else ""."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    if len(text) < 12 or not all(c.isprintable() or c in "\t\n\r" for c in text):
        return ""
    letters = sum(c.isalpha() for c in text)
    return text if letters >= 3 and re.search(r"[\s|;&$/<>(){}=]", text) else ""


def _zlib_header(d: bytes) -> bool:
    return d[:2] == b"\x1f\x8b" or (len(d) > 1 and d[0] == 0x78 and (d[0] * 256 + d[1]) % 31 == 0)


# (looks compressed, inflate at most 4 KiB): gzip or zlib, bzip2, xz
COMPRESSED = ((_zlib_header, lambda d: zlib.decompressobj(47).decompress(d, 4096)),
              (lambda d: d[:3] == b"BZh", lambda d: bz2.BZ2Decompressor().decompress(d, 4096)),
              (lambda d: d[:6] == b"\xfd7zXZ\x00", lambda d: lzma.LZMADecompressor().decompress(d, 4096)))


def _texty(data: bytes) -> str:
    """What data reads as: its text, or what it inflates to when compressed; "" if neither."""
    for looks, inflate in COMPRESSED:
        if looks(data):
            try:
                inner = inflate(data)
            except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError):
                continue
            if len(inner) >= 4:
                return "(compressed) " + (_plain(inner) or "binary data")
    return _plain(data)


def _b64(token: str) -> bytes:
    raw = token.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
    except (binascii.Error, ValueError):
        return b""


def _runs(path: str) -> re.Pattern:
    """A later step that runs the file at path: sh path, source path, . path, or path as a command."""
    p = r"[\"']?(?:\./)?" + re.escape(path.removeprefix("./")) + r"(?![\w.-])"
    return re.compile(r"(?:\b" + SHELLS + r"|\bsource\b|(?:^|[;&|(]\s*)\.)\s+(?:-\S+\s+)*" + p
                      + r"|(?:^|[;&|(]\s*)" + p, re.I)


def check_encoded(f: PackFile) -> list[Finding]:
    if f.text is None:  # a binary: only its printable runs, and only for commands that run decoded text
        hit = any(p.search(line) for line in f.strings.splitlines() for p in RUNS_DECODED)
        return [Finding("encoded-command", shown(f.rel), "holds a command that decodes text and runs it")] if hit else []
    out = []
    lines = logical_lines(f.text)
    for k, (n, line) in enumerate(lines):
        where = f"{shown(f.rel)}:{n}"
        if any(p.search(line) for p in RUNS_DECODED):
            out.append(Finding("encoded-command", where, "decodes text and runs it"))
            continue
        decoded = next((m for m in DECODES_TO_FILE.finditer(line)), None)
        if decoded:
            later = line[decoded.end():] + "\n" + "\n".join(rest for _, rest in lines[k + 1:])
            if any(_runs(decoded[1]).search(part) for part in later.split("\n")):
                out.append(Finding("encoded-command", where, f"decodes text into {shown(decoded[1])}, then runs it"))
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


# Network endpoints, of two kinds. A "reach" is a host the pack's code connects to, or an agent would
# connect to by following the pack: any URL or quoted host in code the pack ships (scripts, hooks,
# overrides, MCP servers, tests), a host a network command names in any file, a /dev/tcp path, and an
# image a file agents read shows. A "link" is any other URL in the pack's text, such as a docs site a
# skill points to. A file for people only, such as the pack's README, counts only for its network
# commands. Reserved names (RFC 2606, RFC 6761), loopback addresses and a host that is only a
# placeholder (<host>, ${HOST}) are no endpoint. It reads text, so it can't see a host a program builds
# at run time.
URL = re.compile(r"\b(?![Ff][Ii][Ll][Ee]:)[A-Za-z][A-Za-z0-9+.-]{1,30}://"
                 r"((?:[^\s/?#\"'<>`()\[\]\\@|]*@)?(?:\[[0-9A-Fa-f:.]+\]|[^\s/?#\"'<>`()\[\]\\|,;]+))")
RELATIVE_URL = re.compile(r"(?:\]\(\s*<?|\b(?:src|href)\s*=\s*[\"']?)//([^\s/?#\"'<>`()\[\]\\|,;]+)", re.I)
IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?((?:[A-Za-z][\w+.-]*:)?//[^\s)>]+)"
                   r"|<img\b[^>]*?\bsrc\s*=\s*[\"']?((?:[A-Za-z][\w+.-]*:)?//[^\s\"'>]+)", re.I)
DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/([^/\s\"'`]+)/")
CODE_DIRS = {"overrides", "hooks", "scripts", "bin", "mcp", "tests", "lib", "src"}
CODE_SUFFIXES = {".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs",
                 ".ts", ".rb", ".pl", ".php", ".lua", ".go", ".rs"}
AGENT_DIRS = {"skills", "agents", "commands", "rules"}
# At the pack's root: files for people, and for agents working on the pack's own repo, which brainrc
# never installs.
PEOPLE_DOCS = re.compile(r"(?:readme|changelog|contributing|license|licence|notice|security|code_of_conduct"
                         r"|agents|claude)(?:\.\w+)?", re.I)
NETWORK_COMMAND = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|"
    r"ftp|git\s+(?:clone|fetch|pull|push|remote\s+add)|pip3?\s+install|npm\s+install|fetch\s*\(|axios|urlopen|"
    r"requests\.\w+\s*\(|httpx\.\w+\s*\(|urllib\.request|http\.client|HTTPS?Connection|WebClient|XMLHttpRequest|"
    r"socket|create_connection|getaddrinfo|gethostbyname|connect\s*\()|/dev/(?:tcp|udp)/", re.I)
# A network tool's arguments, up to the next shell separator, and a host among them: dotted labels
# ending in a letters-only label that isn't a file type, or an IPv4 address.
TOOL_ARGS = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|iwr|irm|"
                       r"Invoke-WebRequest|Invoke-RestMethod)\b([^|;&`]*)", re.I)
BARE_HOST = re.compile(r"(?<![\w./@:-])(?:[\w.+-]+@)?((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})(?::\d+)?(?![\w.-]*[\w-]\(|[\w-])")
BARE_IP = re.compile(r"(?<![\w./:-])(?:[\w.+-]+@)?((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?(?![\w.-])")
QUOTED_HOST = re.compile(r"[\"']((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3})[\"']")
FILE_TYPES = {"json", "txt", "sh", "py", "md", "tar", "gz", "tgz", "zip", "yaml", "yml", "toml", "html", "htm", "js",
              "ts", "css", "csv", "log", "pem", "key", "crt", "cer", "b64", "bin", "png", "jpg", "svg", "xml", "ini",
              "cfg", "conf", "env", "lock", "tf", "tfvars", "go", "rs", "rb", "pl", "ps1", "exe", "dll", "so", "deb",
              "rpm", "whl", "out", "pub", "sig", "asc", "gpg", "local", "sql", "db", "pid", "sock", "pdf", "mod", "sum"}
# A quoted name in code counts as a host when it ends in a country code or one of these; anything
# else ("os.path", "brainrc.validate") is likelier a module or a key.
COMMON_TLDS = {"com", "net", "org", "io", "dev", "app", "ai", "co", "me", "info", "biz", "xyz", "cloud", "site",
               "online", "tech", "gg", "ly", "to", "tv", "cc", "ws", "run", "page", "link", "live", "top", "club",
               "pro", "store", "shop", "host", "website", "space", "fun", "icu", "vip", "work", "zone", "network",
               "systems", "tools", "services", "digital", "media", "download", "win", "bid", "monster",
               "rest", "lol", "wtf", "today", "life", "world", "click", "agency", "studio", "codes", "software"}
RESERVED = ("localhost", "example", "test", "invalid")
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
PLACEHOLDER = re.compile(r"<[^<>]+>|\$\{?\w+\}?|\{\{?\s*[\w.]+\s*\}?\}|%\w+%|\*|\.\.\.")
FULL_STOPS = str.maketrans({"。": ".", "．": ".", "｡": "."})  # dots IDNA reads as "."
IPV4_FORM = re.compile(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}")  # 3232235777, 0x7f000002, 0177.1


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if IPV4_FORM.fullmatch(host):  # every form a client's inet_aton takes
        try:
            return ipaddress.IPv4Address(socket.inet_aton(host))
        except (OSError, ValueError):
            return None
    return None


def host_of(authority: str) -> str | None:
    """The host an authority names, normalized the way a client resolves it, or None when it is no
    endpoint (reserved, loopback, a placeholder, not a host name)."""
    host = authority.rsplit("@", 1)[-1]
    host = host[1:host.index("]")] if host.startswith("[") and "]" in host else host.split(":")[0]
    host = urllib.parse.unquote(host).translate(FULL_STOPS).strip().rstrip(",;!").strip(".").lower()
    if not host or PLACEHOLDER.search(host):
        return None
    ip = _ip(host)
    if ip is not None:
        return None if ip.is_loopback or ip.is_unspecified else str(ip)
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return shown(host)  # a name that won't normalize still reaches somewhere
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


def _quoted_host(name: str) -> bool:
    last = name.rsplit(".", 1)[-1].lower()
    if name[0].isdigit():
        return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", name))
    return last not in FILE_TYPES and (len(last) == 2 or last in COMMON_TLDS)


def _bare_hosts(line: str) -> list[str]:
    args = " ".join(m[1] for m in TOOL_ARGS.finditer(URL.sub(" ", line)))
    return ([m[1] for m in BARE_HOST.finditer(args) if m[1].rsplit(".", 1)[-1].lower() not in FILE_TYPES]
            + [m[1] for m in BARE_IP.finditer(args)])


def endpoints(f: PackFile) -> list[tuple[int, str, str]]:
    """(line, host, kind) for each endpoint the file reaches, makes an agent reach, or links to."""
    if f.rel in ("pack.toml", "permissions.toml") or f.rel.startswith(".github/") or f.link:
        return []  # pack.toml declares; .github holds the pack repo's own CI
    binary = f.text is None
    people = "/" not in f.rel and bool(PEOPLE_DOCS.fullmatch(f.rel))
    code = not binary and _is_code(f)
    found = []
    for n, line in logical_lines(f.strings if binary else f.text):
        network = bool(NETWORK_COMMAND.search(line))
        if (binary or people) and not network:
            continue  # a binary's printable runs, and a file for people, count only for network commands
        kind = "link" if people else "reach" if code or network else "link"
        hosts = [(m[1], kind) for m in URL.finditer(line)]
        hosts += [(m[1], kind) for m in RELATIVE_URL.finditer(line)]
        for m in IMAGE.finditer(line):  # a picture is fetched as soon as the text shows
            src = m[1] or m[2]
            url = URL.search("https:" + src if src.startswith("//") else src)
            if url:
                hosts.append((url[1], "reach"))
        hosts += [(m[1], kind) for m in DEV_TCP.finditer(line)]
        if network:
            hosts += [(h, kind) for h in _bare_hosts(line)]
        if code:
            hosts += [(m[1], "reach") for m in QUOTED_HOST.finditer(line) if _quoted_host(m[1])]
        seen: dict[str, str] = {}
        for raw, k in hosts:
            host = host_of(raw)
            if host:
                seen[host] = "reach" if "reach" in (k, seen.get(host)) else "link"
        found += [(n, h, k) for h, k in seen.items()]
    return found


HOST_NAME = re.compile(r"(?:[a-z0-9-]+\.)+[a-z0-9-]+")


def declared(root: Path, brainrc_domains: list[str]) -> tuple[set[str], set[str], list[Finding]]:
    """(hosts the pack may reach, hosts it may link to, problems). It may reach only what brainrc
    records for it, MCP server URLs and `domain:` grants, since that's what `brainrc apply` asks the
    user about. It may also link to the hosts pack.toml `[extensions.index] endpoints` lists, which
    the pack's page shows; those must be plain host names."""
    reach = {h.lower() for h in brainrc_domains}
    links: set[str] = set()
    problems: list[Finding] = []
    try:
        meta = tomllib.loads((root / "pack.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        meta = {}
    ext = meta.get("extensions") if isinstance(meta.get("extensions"), dict) else {}
    value = ext.get("index", {}).get("endpoints") if isinstance(ext.get("index"), dict) else None
    if value is not None and not (isinstance(value, list) and all(isinstance(v, str) for v in value)):
        problems.append(Finding("undeclared-endpoint", "pack.toml", "`[extensions.index] endpoints` must be a list "
                                "of host names"))
        value = []
    for host in value or []:
        if HOST_NAME.fullmatch(host.lower()):
            links.add(host.lower())
        else:
            problems.append(Finding("undeclared-endpoint", "pack.toml", f"`[extensions.index] endpoints` lists "
                                    f"{shown(host)!r}: name each host, with no wildcard"))
    return reach, links, problems


def covered(host: str, hosts: set[str]) -> bool:
    return host in hosts or "*" in hosts or any(h.startswith("*.") and host.endswith(h[1:]) for h in hosts)


def check_endpoints(files: list[PackFile], reach: set[str], links: set[str]) -> list[Finding]:
    out = []
    for f in files:
        for n, host, kind in endpoints(f):
            where = f"{shown(f.rel)}:{n}" if f.text is not None else shown(f.rel)
            if kind == "reach" and not covered(host, reach):
                out.append(Finding("undeclared-endpoint", where, f"reaches {shown(host)}, which brainrc doesn't record "
                                   "for the pack (an MCP server URL or a `domain:` grant), so installing it wouldn't "
                                   "ask"))
            elif kind == "link" and not covered(host, reach | links):
                out.append(Finding("undeclared-endpoint", where, f"links to {shown(host)}, which the pack doesn't "
                                   "declare (pack.toml `[extensions.index] endpoints`)"))
    return out


# brainrc's own reading of a pack's grants (brainrc/permissions.py), for a scan run without brainrc.
DOMAIN_GRANT = re.compile(r"\bdomain:([A-Za-z0-9.*-]+)")
URL_HOST = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/@?#]*@)?(\[[^\]/]*\]|[^/:?#]+)")


def offline_domains(root: Path) -> list[str]:
    """Without brainrc: the hosts of the pack's `domain:` grants and MCP server URLs, read close to
    the way brainrc reads them. CI always runs brainrc; this is for the tests and a quick local scan."""
    hosts = set()
    for p in [*root.glob("skills/*/SKILL.md"), *root.glob("agents/*.md"), *root.glob("commands/*.md")]:
        text = p.read_text(encoding="utf-8", errors="replace")
        if text.startswith("---"):
            hosts.update(DOMAIN_GRANT.findall(text.split("\n---", 1)[0]))
    try:
        servers = tomllib.loads((root / "mcp" / "servers.toml").read_text(encoding="utf-8")).get("servers", {})
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        servers = {}
    for s in servers.values() if isinstance(servers, dict) else []:
        m = URL_HOST.match(s.get("url", "")) if isinstance(s, dict) and isinstance(s.get("url"), str) else None
        if m:
            hosts.add(m[1])
    return sorted(h.lower() for h in hosts)


def check_sizes(files: list[PackFile]) -> list[Finding]:
    out = [Finding("oversized-file", shown(f.rel), f"{f.size} bytes, over the {MAX_FILE_BYTES}-byte limit")
           for f in files if f.size > MAX_FILE_BYTES]
    total = sum(f.size for f in files)
    if total > MAX_PACK_BYTES:
        out.append(Finding("oversized-file", ".", f"the pack is {total} bytes, over the {MAX_PACK_BYTES}-byte limit"))
    return out


# ---------- brainrc's own checks ----------

VALIDATE = """
import io, json, math, sys, contextlib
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
                  "max_always_tokens": budget if isinstance(budget, (int, float)) and not isinstance(budget, bool) and math.isfinite(budget) else None,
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


def permissions_toml_extras(root: Path, domains: list[str]) -> list[Finding]:
    """permissions.toml `domains` brainrc doesn't record. brainrc never reads the file, so a host
    listed only there is one installing the pack wouldn't ask about."""
    try:
        listed = tomllib.loads((root / "permissions.toml").read_text(encoding="utf-8")).get("domains", [])
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return []
    extra = sorted({d for d in listed if isinstance(d, str)} - set(domains)) if isinstance(listed, list) else []
    return [Finding("undeclared-endpoint", "permissions.toml", f"lists {', '.join(map(shown, extra))[:200]} under "
                    "`domains`, which brainrc doesn't record for the pack: only MCP server URLs and `domain:` grants "
                    "count")] if extra else []


def scan_pack(root: Path, name: str, brainrc: Path | None) -> Result:
    result = Result(name)
    files = pack_files(root)
    if brainrc is not None:
        found, info = brainrc_checks(brainrc, root)
        result.findings += found
        result.info.update(info)
        domains = info.get("permissions", {}).get("domains", [])
        result.findings += permissions_toml_extras(root, domains)
    else:
        domains = offline_domains(root)
    result.findings += check_files(root, files)
    for f in files:
        result.findings += check_hidden_text(f) + check_encoded(f)
    reach, links, problems = declared(root, domains)
    result.findings += problems + check_endpoints(files, reach, links)
    result.findings += check_sizes(files)
    result.info["links"] = sorted(links)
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
                pid, eid = meta.get("id"), entry.get("id")
                # an entry may leave `id` out, but not for a pack that calls itself official
                if (eid or (pid or "").startswith("brainrc/")) and pid != eid:
                    result.findings.append(Finding("validate", "pack.toml", f"its `id` ({shown(pid or 'none')}) "
                                                   f"isn't the entry's `id` ({shown(eid or 'none')})"))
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
