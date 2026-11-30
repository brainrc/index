"""Tests for scripts/pages.py: the site it builds from a scan report. Offline, no brainrc needed."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import pages  # noqa: E402

GO = {"name": "go", "id": "brainrc/go", "tier": "official", "tag": "v1.0.0", "commit": "a" * 40,
      "description": "Go services", "permissions": {}, "always_tokens": 119, "max_always_tokens": 200,
      "findings": []}
HOOKED = {"name": "acme-hooks", "permissions": {"hooks": ["claude PreToolUse [Bash] check.sh"],
                                                "tools": ["agent x: Read", "agent x: Bash"]},
          "always_tokens": 900, "max_always_tokens": 300, "findings": []}


class BadgeTest(unittest.TestCase):
    def test_eval_delta_is_not_measured(self):
        for pack in (GO, HOOKED, {"name": "x", "eval_delta": 12}):
            self.assertEqual(pages.evals_badge(pack), ("not measured", "none"))

    def test_permissions(self):
        self.assertEqual(pages.permissions_badge(GO), ("none", "good"))
        self.assertEqual(pages.permissions_badge(HOOKED), ("1 hook, 2 tool grants", "warn"))
        self.assertEqual(pages.permissions_badge({"permissions": {"tools": ["agent x: Read"]}}),
                         ("1 tool grant", "good"))
        self.assertEqual(pages.permissions_badge({"permissions": {"domains": ["api.acme.dev"]}}), ("1 domain", "warn"))
        self.assertEqual(pages.permissions_badge({}), ("unknown", "none"))

    def test_tokens(self):
        self.assertEqual(pages.tokens_badge(GO), ("~119 of its 200", "good"))
        self.assertEqual(pages.tokens_badge(HOOKED), ("~900 of its 300", "bad"))
        self.assertEqual(pages.tokens_badge({"always_tokens": 50}), ("~50, no budget", "warn"))
        self.assertEqual(pages.tokens_badge({}), ("unknown", "none"))

    def test_svg_escapes_text(self):
        svg = pages.badge_svg("label", "<b>&", "good")
        self.assertIn("&lt;b&gt;&amp;", svg)
        self.assertNotIn("<b>", svg)


class SiteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.out = self.tmp / "site"

    def build(self, packs):
        return pages.build({"version": 1, "packs": packs}, self.out)

    def test_pages_and_badges(self):
        bad = {**HOOKED, "name": "bad", "findings": [{"check": "hidden-text", "where": "SKILL.md:3", "message": "2 invisible"}]}
        self.assertEqual(self.build([HOOKED, GO, bad]), ["acme-hooks", "bad", "go"])
        for name in ("go", "acme-hooks", "bad"):
            self.assertTrue((self.out / "packs" / f"{name}.html").is_file())
            for kind in ("evals", "permissions", "tokens"):
                self.assertTrue((self.out / "badges" / name / f"{kind}.svg").is_file())
        index = (self.out / "index.html").read_text()
        self.assertIn('href="packs/go.html"', index)
        self.assertIn('src="badges/go/tokens.svg"', index)
        go = (self.out / "packs" / "go.html").read_text()
        self.assertIn("Passed the publish scan", go)
        self.assertIn("Not measured", go)
        self.assertIn("brainrc add go", go)
        hooked = (self.out / "packs" / "acme-hooks.html").read_text()
        self.assertIn("claude PreToolUse [Bash] check.sh", hooked)
        bad_page = (self.out / "packs" / "bad.html").read_text()
        self.assertIn("Failed the publish scan", bad_page)
        self.assertNotIn("brainrc add bad", bad_page)
        self.assertIn("Failed the publish scan", index)
        self.assertEqual(json.loads((self.out / "report.json").read_text())["packs"][1]["name"], "go")

    def test_links(self):
        self.build([{**GO, "links": ["docs.acme.dev", "<b>x</b>"]}])
        go = (self.out / "packs" / "go.html").read_text()
        self.assertIn("<code>docs.acme.dev</code>", go)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", go)
        self.build([GO])
        self.assertNotIn("<h2>Links</h2>", (self.out / "packs" / "go.html").read_text())

    def test_text_is_escaped(self):
        evil = '<script>"x"</script>\u202e\u200b\ufffe'
        self.build([{**GO, "description": evil, "tier": evil, "tag": evil, "commit": evil, "id": evil,
                     "permissions": {key: [evil] for key, _ in pages.KINDS},
                     "findings": [{"check": evil, "where": evil, "message": evil}]}])
        for path in self.out.rglob("*"):
            if path.suffix in (".html", ".svg"):
                text = path.read_text()
                with self.subTest(path.name):
                    for bad in ("<script>", "\u202e", "\u200b", "\ufffe"):
                        self.assertNotIn(bad, text)
        self.assertIn("&lt;script&gt;&quot;x&quot;", (self.out / "packs" / "go.html").read_text())

    def test_evals_badge_shows_no_number(self):
        self.build([{**GO, "eval_delta": 12}])
        svg = (self.out / "badges" / "go" / "evals.svg").read_text()
        self.assertIn("not measured", svg)
        self.assertNotRegex(svg.split("<title>")[1].split("</title>")[0], r"\d")
        self.assertIn('alt="eval delta: not measured"', (self.out / "index.html").read_text())

    def test_bad_names_are_skipped(self):
        bad = ["../escape", "a/b", "..", "Up", "go\n", ""]
        self.assertEqual(self.build([{**GO, "name": n} for n in bad] + [GO]), ["go"])
        written = {p.relative_to(self.tmp).as_posix() for p in self.tmp.rglob("*")}
        self.assertEqual({w.split("/")[0] for w in written}, {"site"})
        self.assertEqual({w.split("/")[1] for w in written if w.count("/")},
                         {"index.html", "report.json", "packs", "badges", pages.MARKER})
        self.assertEqual(sorted((self.out / "packs").iterdir()), [self.out / "packs" / "go.html"])

    def test_permissions_must_be_lists_of_text(self):
        for perms in ({"tools": "Bash"}, {"hooks": 3}, {"mcp": [1]}):
            with self.subTest(perms):
                self.assertEqual(pages.permissions_badge({"permissions": perms}), ("unknown", "none"))
                self.build([{**GO, "permissions": perms}])
                self.assertIn("Unknown", (self.out / "packs" / "go.html").read_text())

    def test_missing_tier_is_community(self):  # the index format's default
        self.build([{k: v for k, v in GO.items() if k != "tier"}])
        self.assertIn(">community<", (self.out / "index.html").read_text())

    def test_empty_index(self):
        self.assertEqual(self.build([]), [])
        self.assertIn("lists no packs yet", (self.out / "index.html").read_text())

    def test_rebuild_replaces_the_site(self):
        self.build([GO, HOOKED])
        self.build([GO])
        self.assertFalse((self.out / "packs" / "acme-hooks.html").exists())

    def test_refuses_another_folder(self):
        self.out.mkdir()
        (self.out / "keep.txt").write_text("mine")
        (self.out / "report.json").write_text("{}")  # the scanner's report beside it isn't a site
        with self.assertRaises(SystemExit):
            self.build([GO])
        self.assertTrue((self.out / "keep.txt").is_file())

    def test_main(self):
        report = self.tmp / "report.json"
        report.write_text(json.dumps({"version": 1, "packs": [GO]}))
        self.assertEqual(pages.main(["--report", str(report), "--out", str(self.out)]), 0)
        self.assertTrue((self.out / "index.html").is_file())
        self.assertEqual(pages.main(["--report", str(self.tmp / "missing.json"), "--out", str(self.out)]), 1)


if __name__ == "__main__":
    unittest.main()
