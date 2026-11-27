# Contributing

Contributions are welcome. Please keep the security contract narrow and testable.

## Development setup

```bash
python3 -m pip install -e .
PYTHONPATH=src python3 -m unittest discover -s tests
```

Before sending a change:

1. Run the full unittest suite.
2. Run every file in `examples/` with `PYTHONPATH=src`.
3. Build a wheel and source distribution.
4. Run `python3 scripts/check_dist.py dist`.
5. Keep runtime dependencies empty.
6. Keep matcher implementation independent of `re` and `fnmatch`.

## Security invariants

- User-controlled globs must never enter a backtracking regex engine.
- Brace expansion must be measured before result allocation.
- Policy and result objects must remain immutable, including indirect `object.__setattr__` writes.
- Bytes-like inputs must be length-checked before copying or decoding.
- New public errors need stable `PYGLOBCAGE_*` codes and deterministic tests.
- Resource-limit failures must fail closed.

## Style

The project supports Python 3.9 through 3.13. Use standard-library modules only. Keep functions deterministic and avoid filesystem access unless an API explicitly opts into it.
