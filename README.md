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

## License

[MIT](LICENSE)
