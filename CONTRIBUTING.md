# Contributing to THREATLENS

Thanks for helping improve THREATLENS. Focused bug fixes, detection rules, documentation, and examples are all useful.

## Before you start

- Search existing issues and pull requests to avoid duplicate work.
- For a large feature or behavior change, open an issue first and describe the use case.
- Never commit real credentials, production logs, personal data, or sensitive indicators. Use reserved documentation IP ranges in examples.

## Local setup

THREATLENS requires Python 3.12 or newer.

```bash
git clone https://github.com/PashalisKoukos/threatlens.git
cd threatlens
python -m venv .venv
python -m pip install -e ".[dev]"
```

## Make a change

1. Create a branch for your change.
2. Keep the change focused and explain behavior that is not obvious in clear English comments or docstrings.
3. Add or update tests when behavior changes.
4. Run `ruff check .` and `pytest -q` before submitting.
5. Open a pull request with the problem, solution, and verification steps.

Detection changes should explain their assumptions and include examples that cover both matching and non-matching events. Avoid claiming that a heuristic proves malicious intent.

## Pull request checklist

- [ ] The change addresses a specific issue or documented need.
- [ ] Documentation and examples match the implemented behavior.
- [ ] No secrets or sensitive real-world log data are included.
- [ ] Lint and relevant tests pass locally.

## Reporting security issues

Please use GitHub's private vulnerability reporting feature when it is enabled for this repository. If it is unavailable, contact the repository owner privately instead of posting exploit details publicly.
