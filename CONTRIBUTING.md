# Contributing to Panoptes

Thanks for your interest in improving Panoptes. This project is a
**non-destructive** scanner for **authorized** security testing — contributions
are expected to keep that posture.

## Ground rules

- **Non-destructive by design.** New checks must not damage, exfiltrate at scale,
  or persist changes on a target. Detection and *bounded, read-only* proof only.
- **Authorized use only.** Features assume the operator has permission to test the
  target (`--i-am-authorized`). Don't add anything whose only purpose is evasion,
  mass targeting, or weaponized post-exploitation.
- **Deterministic and low-false-positive.** Prefer confirmable signals over noisy
  heuristics; wire confirmation where you can.

## Development setup

```bash
git clone https://github.com/MUKTESH324/panoptes.git
cd panoptes
python -m venv .venv && source .venv/bin/activate
pip install -U pip
pip install -e ".[dev]"
```

## Before you open a PR

Run the full gate locally — CI runs the same:

```bash
ruff check src tests
mypy src
pytest -q
```

- Add tests for any new behaviour (plugins get a fixture-driven test).
- Keep public behaviour documented in the `README.md` and note user-facing
  changes in `CHANGELOG.md` under `[Unreleased]`.
- One logical change per PR; keep commits focused.

## Adding a check plugin

1. Add `src/panoptes/plugins/<name>.py` implementing the plugin interface and
   registering itself in the registry.
2. Emit `Finding`s with a `cwe`/`owasp` mapping and clear evidence.
3. Add `tests/test_<name>.py` using the `FakeClient` fixture from `conftest.py`.

## Reporting bugs / requesting features

Use the issue templates. For anything security-sensitive about Panoptes itself,
see [`SECURITY.md`](SECURITY.md) instead of filing a public issue.
