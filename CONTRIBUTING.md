# Contributing to toolveil

Thank you for helping keep AI applications safe and privacy-preserving!

## Local Setup

```bash
git clone https://github.com/musbabaff/toolveil.git
cd toolveil
pnpm install
pnpm verify
pnpm test:python
```

## Adding a Detection Rule

1. Add your rule to `src/rules/pii.ts` (with a deterministic `validate` checksum whenever applicable) or `src/rules/secrets.ts`.
2. Mirror the rule in `python/toolveil/__init__.py` when appropriate.
3. Add positive AND negative (false-positive) test cases in `test/toolveil.test.ts` (and `python/tests/test_toolveil.py`).
4. Never commit real production credentials or real personal PII in test vectors — use synthetic checksum-valid test numbers only.
