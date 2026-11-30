# brainrc pack index

The packs that [brainrc](https://github.com/brainrc/brainrc) can find and install by name:

```bash
brainrc search terraform
brainrc add terraform-aws
```

Both read [`packs.json`](packs.json) from this repo. Each entry names a pack's git repo, its
release tag, and its tier: `official` (brainrc's own packs), `verified` (a third party whose
signing workflow the index records) or `community`. brainrc's
[pack index docs](https://github.com/brainrc/brainrc/blob/main/docs/packs/pack-index.md) describe
every key, how `add` checks a pack before it links it, and how official and verified packs are
signed.

The index lists no packs yet.

## What CI checks

A pull request that adds or changes an entry runs the publish scanner, `scripts/scan.py`, on that
pack at its tag; a push to `main` and a weekly run scan every entry. A pull request's scan runs from
the base branch (`pull_request_target`), so a change to `scripts/` or `.github/` applies to entries
added after it merges, and the pull request's packs.json is only read. The checks are best effort:
they catch the common ways to hide instructions or reach out, not every one, so a reviewer still
reads each new pack. The scan fails on:

- **The entry:** `commit` must be the commit its `tag` points to, and the pack's `name` and `id`
  must match the entry's. Only a pack from `https://github.com/brainrc/` may have the `official`
  tier or a `brainrc/` id, and it needs both.
- **brainrc's checks:** what `brainrc validate --pack` reports, at the brainrc tag the workflow pins.
  The pack's own tests and validator don't run, since its code isn't trusted yet. `brainrc add`
  also checks a pack against the user's own setup when they install it; that part can't run here.
- **Files:** a symlink that leaves the pack or points at nothing, a NUL byte in a text file, a
  control character in a file name, and an archive or PDF, whose contents the scan can't read.
  An image or font must start the way its kind does; one that doesn't is scanned as text.
- **Hidden text:** invisible Unicode, such as zero-width and bidi control characters, tag
  characters, variation selectors that smuggle bytes, and unassigned or private-use code points.
  A byte order mark at the start of a file, the joiners inside emoji and in scripts that need them,
  and the England, Scotland and Wales flags are fine. In markdown under `skills/`, `agents/`,
  `commands/` or `rules/`, an HTML comment (outside `templates/`) or a `[//]: #` comment fails too,
  since agents read them and readers don't see them.
- **Encoded commands:** base64 or hex that decodes to text or to compressed data, and commands
  that decode text and run it (`base64 -d | sh`, `powershell -enc`, `exec(b64decode(...))`), or
  decode it into a file they then run.
- **Undeclared network endpoints:** a host the pack reaches, from its code (scripts, hooks,
  overrides, MCP servers, tests), a network command in any file, a `/dev/tcp` path or an image a
  file agents read shows, must be one brainrc records for it: an MCP server URL or a `domain:` grant
  such as `allowed-tools: WebFetch(domain:api.acme.dev)`, which `brainrc apply` asks the user about.
  `permissions.toml` doesn't declare anything, since brainrc never reads it. Any other URL in the
  pack, such as a docs site a skill links to, needs its host in `pack.toml`, by name with no
  wildcard; the pack's page lists them:

  ```toml
  [extensions.index]
  endpoints = ["docs.acme.dev"]
  ```

  The pack's README, changelog, license, AGENTS.md and CLAUDE.md count only for network commands.
  Reserved names such as `example.com` and `localhost`, and loopback addresses, don't count.
- **Oversized files:** a file over 256 KiB, or a pack over 2 MiB.

To scan a pack folder before you send it, with brainrc cloned beside this repo:

```bash
python3 scripts/scan.py --path ../my-pack --brainrc ../brainrc
```

Tests: `python3 -m unittest discover -s tests` (they use `../brainrc` or `$BRAINRC` when there).
Each check has a fixture in [tests/fixtures](tests/fixtures).

## Pack pages and badges

Each scan of `main` also builds a page per pack (`scripts/pages.py`, from the scanner's report), with
three badges drawn from the pack at its tag:

- **Eval delta:** "not measured" for now. Graded evals need a model, and nothing in this repo's CI
  calls one.
- **Permissions:** the hooks, MCP servers, tool grants and network domains installing the pack adds,
  as `brainrc.lock` records them and `brainrc apply` asks about.
- **Always-loaded tokens:** what the pack's rules and descriptions add to every session, as brainrc
  counts them, against the `max_always_tokens` in its `pack.toml`.

The page also lists the hosts the pack declares links to. A pack that fails the scan keeps its page,
which says it failed and drops the install line. A pack's README can embed its badges from
`badges/<name>/evals.svg`, `permissions.svg` and `tokens.svg` on the published site. CI publishes the
site from `main` once GitHub Pages is set to deploy from GitHub Actions and the repository variable
`PUBLISH_PAGES` is `true`.

## License

[MIT](LICENSE)
