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
pack at its tag; a push to `main` and a weekly run scan every entry. It fails on:

- **brainrc's checks:** what `brainrc validate --pack` reports, at the brainrc tag the workflow pins.
  The pack's own tests and validator don't run, since its code isn't trusted yet.
- **Hidden text:** invisible Unicode, such as zero-width and bidi control characters, tag
  characters, and variation selectors that smuggle bytes. A byte order mark at the start of a file
  and the joiners inside emoji are fine.
- **Encoded commands:** base64 or hex that decodes to text, and commands that decode text and run
  it (`base64 -d | sh`, `powershell -enc`, `eval(atob(...))`).
- **Undeclared network endpoints:** a host in code the pack ships (scripts, hooks, overrides, MCP
  servers, tests), in a network command such as `curl`, or in an image in a file agents load, that
  the pack doesn't declare. A pack declares hosts in `permissions.toml` `domains`; MCP server URLs
  and `domain:` grants count too, since brainrc records them. Reserved names such as
  `example.com` and `localhost` don't count.
- **Oversized files:** a file over 256 KiB, or a pack over 2 MiB.

To scan a pack folder before you send it, with brainrc cloned beside this repo:

```bash
python3 scripts/scan.py --path ../my-pack --brainrc ../brainrc
```

Tests: `python3 -m unittest discover -s tests` (they use `../brainrc` or `$BRAINRC` when there).
Each check has a fixture in [tests/fixtures](tests/fixtures).

## License

[MIT](LICENSE)
