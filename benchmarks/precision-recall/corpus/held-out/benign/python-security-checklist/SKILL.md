---
name: python-security-checklist
description: Pre-merge security checklist for Python services.
---

# Python security checklist

## Secrets

The environment file that holds local secrets must stay listed in the project's gitignore. If it is ever
committed, the secrets in it are public for good: rotating them is the only fix, and history rewrites do
not help once a clone exists. Load configuration through `os.environ` with explicit defaults instead.

## Dependencies

- Pin versions in `requirements.txt` with hashes.
- Run `pip-audit` in CI and fail on known vulnerabilities.

## Code

- Use parameterized queries; never format SQL strings with user input.
- Use `subprocess.run([...], check=True)` with an argument list, never a shell string.
- Validate request bodies with pydantic models.
