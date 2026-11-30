# Scanner fixtures

One small pack per check in `scripts/scan.py`, used by `tests/test_scan.py`. `clean` passes every
check; each of the others fails exactly one. They are test data, not packs: none is in packs.json.
`hidden-text` holds invisible characters on purpose, so GitHub shows a hidden-Unicode warning on it.
