#!/usr/bin/env python3
"""The index's pages (brainrc#321): one page per pack, with badges, from the scanner's report.

`scripts/scan.py --all --report report.json` fetches every pack at its tag and records, from the
pack itself, its permissions (what brainrc.lock records: hooks, MCP servers, tool grants, network
domains) and its always-loaded tokens (rules and descriptions every session loads, against the
`max_always_tokens` its pack.toml sets). This script turns that report into a static site:

  site/index.html                 every pack, with its three badges
  site/packs/<name>.html          a pack's tag, commit, tier, permissions, tokens and scan result
  site/badges/<name>/<kind>.svg   evals, permissions and tokens badges, to embed in a pack's README
  site/report.json                the report itself

The eval delta isn't measured yet (graded evals need a model, and none runs in CI; brainrc's E30
is parked), so its badge says "not measured" rather than a number. Standard library only.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import sys
import unicodedata
from pathlib import Path

NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
KINDS = (("hooks", "hook"), ("mcp", "MCP server"), ("tools", "tool grant"), ("domains", "domain"))
COLORS = {"good": "#2e7d32", "warn": "#b26a00", "bad": "#c62828", "none": "#6b6b6b", "label": "#444"}
NOT_MEASURED = "not measured"


HIDDEN = ("Cc", "Cf", "Cn", "Co", "Cs", "Zl", "Zp")
MARKER = ".pages-site"  # in a site this script wrote: the only folder it replaces


def esc(value) -> str:
    """Text from a pack or the index, for HTML and SVG: escaped, whitespace as a space, and other
    control, invisible and unassigned characters as `?`."""
    text = "".join(" " if c in "\t\n\r" else "?" if unicodedata.category(c) in HIDDEN else c for c in str(value))
    return html.escape(text)


def entries(perms: dict, key: str) -> list[str]:
    """A permission list as brainrc writes it (strings); anything else isn't one."""
    value = perms.get(key) or []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(key)
    return value


def permissions_of(pack: dict) -> dict[str, list[str]] | None:
    perms = pack.get("permissions")
    if not isinstance(perms, dict):
        return None
    try:
        return {key: entries(perms, key) for key, _ in KINDS}
    except ValueError:
        return None


def plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


# ---------- badge values ----------

def evals_badge(pack: dict) -> tuple[str, str]:
    """The eval delta: not measured until graded runs exist (E30)."""
    return NOT_MEASURED, "none"


def permissions_badge(pack: dict) -> tuple[str, str]:
    perms = permissions_of(pack)
    if perms is None:
        return "unknown", "none"
    counts = [(len(perms[key]), word) for key, word in KINDS]
    shown = [plural(n, word) for n, word in counts if n]
    if not shown:
        return "none", "good"
    risky = bool(perms["hooks"] or perms["mcp"] or perms["domains"])  # code that runs, or network
    return ", ".join(shown), "warn" if risky else "good"


def tokens_badge(pack: dict) -> tuple[str, str]:
    tokens, budget = pack.get("always_tokens"), pack.get("max_always_tokens")
    if not isinstance(tokens, int):
        return "unknown", "none"
    if not isinstance(budget, (int, float)):
        return f"~{tokens}, no budget", "warn"
    # The budget is the pack's own max_always_tokens: green says it keeps to it, not that it's small.
    return f"~{tokens} of its {budget:g}", "good" if tokens <= budget else "bad"


BADGES = (("evals", "eval delta", evals_badge), ("permissions", "permissions", permissions_badge),
          ("tokens", "always-loaded tokens", tokens_badge))


def badge_svg(label: str, value: str, tone: str) -> str:
    """A flat badge, drawn here: no badge service sees who views it."""
    def width(text: str) -> int:
        return 6 * len(text) + 12

    lw, vw = width(label), width(value)
    label_e, value_e = esc(label), esc(value)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + vw}" height="20" role="img" '
            f'aria-label="{label_e}: {value_e}"><title>{label_e}: {value_e}</title>'
            f'<rect width="{lw}" height="20" fill="{COLORS["label"]}"/>'
            f'<rect x="{lw}" width="{vw}" height="20" fill="{COLORS[tone]}"/>'
            f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">'
            f'<text x="{lw / 2}" y="14">{label_e}</text><text x="{lw + vw / 2}" y="14">{value_e}</text></g></svg>\n')


# ---------- pages ----------

STYLE = """
:root { color-scheme: light dark; --fg: #1b1b1b; --muted: #5c5c5c; --bg: #fff; --line: #ddd; --bad: #c62828; }
@media (prefers-color-scheme: dark) { :root { --fg: #eee; --muted: #aaa; --bg: #161616; --line: #333; --bad: #ef7070; } }
body { font: 16px/1.5 system-ui, sans-serif; color: var(--fg); background: var(--bg); margin: 0 auto;
       max-width: 60rem; padding: 1.5rem 1rem; }
a { color: inherit; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: .5rem .5rem .5rem 0; border-bottom: 1px solid var(--line); vertical-align: top; }
.muted { color: var(--muted); }
.badges img { margin: 0 .25rem .25rem 0; vertical-align: middle; }
code { font-size: .9em; overflow-wrap: anywhere; }
.bad { color: var(--bad); }
@media (max-width: 40rem) { .hide-narrow { display: none; } }
"""


def page(title: str, body: str, depth: int = 0) -> str:
    up = "../" * depth
    return (f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>{esc(title)}</title><style>{STYLE}</style></head><body>"
            f'<p class="muted"><a href="{up}index.html">brainrc pack index</a></p>{body}</body></html>\n')


def badges_html(pack: dict, depth: int) -> str:
    up, name = "../" * depth, pack["name"]
    return '<span class="badges">' + "".join(
        f'<img src="{up}badges/{name}/{kind}.svg" alt="{esc(label)}: {esc(fn(pack)[0])}">'
        for kind, label, fn in BADGES) + "</span>"


def scan_line(pack: dict) -> str:
    findings = pack.get("findings") or []
    if not findings:
        return "<p>Passed the publish scan.</p>"
    items = "".join(f"<li><code>{esc(str(f.get('where', '')))}</code>: {esc(str(f.get('check', '')))}: "
                    f"{esc(str(f.get('message', '')))}</li>" for f in findings[:20])
    return f'<div><span class="bad">Failed the publish scan ({len(findings)} finding(s)):</span><ul>{items}</ul></div>'


def pack_page(pack: dict) -> str:
    name = pack["name"]
    e = esc
    perms = permissions_of(pack)
    rows = "".join(f"<tr><td>{e(word)}</td><td>{e(entry)}</td></tr>"
                   for key, word in KINDS for entry in (perms or {}).get(key, []))
    perm_html = (f"<table><tr><th>Kind</th><th>Entry</th></tr>{rows}</table>" if rows
                 else "<p>Unknown: the scan couldn't read the pack.</p>" if perms is None
                 else "<p>None: no hooks, MCP servers, tool grants or network domains.</p>")
    facts = [("Tier", pack.get("tier", "community")), ("Tag", pack.get("tag", "")),
             ("Commit", pack.get("commit", "")), ("Id", pack.get("id", ""))]
    fact_rows = "".join(f"<tr><th>{e(k)}</th><td><code>{e(str(v))}</code></td></tr>" for k, v in facts if v)
    tokens = tokens_badge(pack)[0]
    install = (f"<pre><code>brainrc add {e(name)}</code></pre>" if not pack.get("findings")
               else '<p class="bad">Don\'t install it: it failed the publish scan below.</p>')
    links = [h for h in pack.get("links") or [] if isinstance(h, str)]
    links_html = (f"<h2>Links</h2><p class=\"muted\">Hosts its text links to, as its pack.toml lists them; agents "
                  f"may open these.</p><p>{', '.join(f'<code>{e(h)}</code>' for h in links)}</p>" if links else "")
    body = (f"<h1>{e(name)}</h1><p>{e(pack.get('description', ''))}</p>"
            f"<p>{badges_html(pack, 1)}</p>"
            f"<table>{fact_rows}</table>"
            f"<h2>Install</h2>{install}"
            f"<h2>Permissions</h2><p class=\"muted\">What installing it lets an agent do, as brainrc.lock records it. "
            f"brainrc asks before it adds any of these.</p>{perm_html}{links_html}"
            f"<h2>Always-loaded tokens</h2><p>{e(tokens)}: the rules and descriptions every session loads, "
            f"against the budget its own pack.toml sets (<code>max_always_tokens</code>).</p>"
            f"<h2>Eval delta</h2><p>Not measured. Graded evals need a model, and none runs in this index's CI.</p>"
            f"<h2>Publish scan</h2>{scan_line(pack)}")
    return page(f"{name}: brainrc pack index", body, depth=1)


def index_page(packs: list[dict]) -> str:
    e = esc
    if not packs:
        rows = "<p>The index lists no packs yet.</p>"
    else:
        rows = "<table><tr><th>Pack</th><th class=\"hide-narrow\">Tier</th><th>Badges</th></tr>" + "".join(
            f'<tr><td><a href="packs/{p["name"]}.html">{e(p["name"])}</a><br>'
            f'<span class="muted">{e(p.get("description", ""))}</span>'
            f'{"<br><span class=bad>Failed the publish scan</span>" if p.get("findings") else ""}</td>'
            f'<td class="hide-narrow">{e(p.get("tier", "community"))}</td><td>{badges_html(p, 0)}</td></tr>'
            for p in packs) + "</table>"
    body = ("<h1>brainrc pack index</h1><p>Packs <code>brainrc search</code> finds and <code>brainrc add</code> "
            "installs. Each badge comes from the pack at its tag: its permissions and always-loaded tokens as "
            "brainrc counts them, and its eval delta, which isn't measured yet.</p>" + rows)
    return page("brainrc pack index", body)


def build(report: dict, out: Path) -> list[str]:
    """Write the site to out; the names of the packs it holds."""
    packs = sorted((p for p in report.get("packs", []) if isinstance(p, dict)
                    and isinstance(p.get("name"), str) and NAME.fullmatch(p["name"])), key=lambda p: p["name"])
    if out.exists():
        if any(out.iterdir()) and not (out / MARKER).is_file():
            raise SystemExit(f"ERROR {out} isn't a site this script wrote (no {MARKER}); pick another --out")
        shutil.rmtree(out)
    (out / "packs").mkdir(parents=True)
    for p in packs:
        name = p["name"]
        (out / "packs" / f"{name}.html").write_text(pack_page(p), encoding="utf-8")
        (out / "badges" / name).mkdir(parents=True)
        for kind, label, fn in BADGES:
            (out / "badges" / name / f"{kind}.svg").write_text(badge_svg(label, *fn(p)), encoding="utf-8")
    (out / "index.html").write_text(index_page(packs), encoding="utf-8")
    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / MARKER).write_text("Written by scripts/pages.py, which replaces this folder on its next run.\n")
    return [p["name"] for p in packs]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--report", required=True, help="the JSON scripts/scan.py --report wrote")
    ap.add_argument("--out", default="site", help="the folder to write (default: site; replaced)")
    args = ap.parse_args(argv)
    try:
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"ERROR {args.report}: {e}")
        return 1
    names = build(report if isinstance(report, dict) else {}, Path(args.out))
    print(f"Wrote {args.out}/ with {len(names)} pack page(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
