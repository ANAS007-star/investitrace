# Contributing to InvestiTrace

Thanks for contributing! InvestiTrace intentionally stays **zero-dependency** (Python 3.10+ stdlib backend + vanilla HTML/CSS/JS frontend) so it remains reliable in offline forensic and hackathon demo environments.

## Local Setup

```powershell
python scripts/generate_samples.py   # optional: regenerate sample evidence & EXIF JPEGs
python -m unittest discover -s tests -v
python app.py
```

## Guidelines

1. Keep core evidence parsing, hashing, and correlation **deterministic and explainable**.
2. Preserve raw timestamps and SHA-256 digests whenever normalizing artifacts.
3. Never commit API keys, `.env` files, or real personal/case data — use synthetic sample files only.
4. Add unit tests under `tests/` for new parsers, correlation rules, or AI checks.
