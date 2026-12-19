# Harbor Tools

- `validate.py` — verifies every task directory under `harbor/` against `harbor/tasks.tsv` (file layout, normalized permissions, and SHA-256 digests).
- `tests/` — offline unit tests (`python3 -m unittest discover -s tools/harbor/tests`).

```bash
python3 tools/harbor/validate.py
python3 -m unittest discover -s tools/harbor/tests
```
