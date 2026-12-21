# Contributing

```
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

- Tests use synthetic fixtures only. Never commit a real CBOM or other organisation's data.
- Golden outputs: `UPDATE_GOLDEN=1 pytest tests/test_assess.py` and review the diff.
- Live test against upstream: `ISMKIT_LIVE=1 pytest -m live`.
- Rule changes: edit `src/ismkit/data/rules/crypto.yaml`, run `ismkit rules check`, and after
  reviewing the ISM wording run `ismkit rules pin --output src/ismkit/data/rules/crypto.pins.json`
  and update `reviewed_against`.
- New release pins: `python scripts/pin_release.py <tag>`.
- Trimmed catalog fixture: `python scripts/make_catalog_fixture.py <release-dir> tests/data/catalog`.
- Australian English in prose. Cite control ids (ISM-1234), not paraphrases you cannot support.
