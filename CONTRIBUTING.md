# Contributing

```
make setup     # virtual environment, and the pre-commit hook that scans for secrets (gitleaks)
make check     # everything CI runs: secrets, style, types, tests
make ship PR=7 # squash-merge, only when every check passed
```

Python 3.13 (Debian 13) and 3.15 (current) are supported and tested. The secret scan needs
gitleaks at the pinned version, or docker.

- Tests use synthetic fixtures only. Never commit a real CBOM or other organisation's data.
- Golden outputs: `UPDATE_GOLDEN=1 pytest tests/test_assess.py` and review the diff.
- Live test against upstream: `ISMKIT_LIVE=1 pytest -m live`.
- Rule changes: edit `src/ismkit/data/rules/crypto.yaml`, run `ismkit rules check`, and after
  reviewing the ISM wording run `ismkit rules pin --output src/ismkit/data/rules/crypto.pins.json`
  and update `reviewed_against`.
- New release pins: `python scripts/pin_release.py <tag>`.
- Trimmed catalog fixture: `python scripts/make_catalog_fixture.py <release-dir> tests/data/catalog`.
- Australian English in prose. Cite control ids (ISM-1234), not paraphrases you cannot support.
