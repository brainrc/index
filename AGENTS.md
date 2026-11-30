# Instructions for AI assistants editing this repo

This repo is public: brainrc's pack index. `brainrc search` and `brainrc add` read its
`packs.json`. brainrc core is [brainrc/brainrc](https://github.com/brainrc/brainrc); its pack index
docs (`docs/packs/pack-index.md`) and `docs/schemas/packs.json.schema.json` define the format.

- Never add secrets, tokens, personal emails, internal hostnames, or absolute paths like
  `/Users/<name>`. Keep it generic: no employer or client names; examples use "acme".
- `packs.json` holds `version` and `packs`, one entry per pack, sorted by `name`. Don't add an
  entry for a pack that isn't released at a tag, and don't list an official pack id under any
  tier but `official`.
- Keep everything here stdlib-only Python 3.11+. Nothing here calls a model, in CI or in tests.
