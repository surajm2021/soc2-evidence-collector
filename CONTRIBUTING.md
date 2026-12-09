# Contributing to soc2-evidence-collector

Thanks for helping make audit evidence less painful. Auditors rely on what this tool reports, so
correctness and transparency matter more than coverage. This guide explains how to set up the
project, the rules every check follows, and how to add one.

## Rules for every check

1. **Read-only.** Only `Describe*`, `Get*` and `List*` calls (plus generating the IAM credential
   report). A check must never change a setting, even to "fix" what it found.
2. **Evidence with every verdict.** Put the data the decision was based on in `evidence`, in a form
   a person can read. "FAIL" without the reason is not evidence.
3. **Failing resources by name.** List them the way an auditor or engineer will recognise them:
   user names, bucket names, key ARNs, database identifiers, regions.
4. **Errors are failures.** If an API call fails (access denied, region not enabled), the check
   reports that region or resource as failing and keeps the error message. Never treat "couldn't
   check" as "passed".
5. **Conservative mapping.** Map a check only to criteria it clearly supports, and explain the
   mapping in the docstring. When unsure, map to fewer criteria.
6. **Deterministic output.** Sort lists in evidence and failing resources, so two runs against the
   same account produce the same files and diffs stay meaningful.

## Development setup

```bash
git clone https://github.com/surajm2021/soc2-evidence-collector.git
cd soc2-evidence-collector
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

Run what CI runs:

```bash
ruff check .
ruff format --check .
pytest -q
```

Tests use [moto](https://github.com/getmoto/moto), so no AWS credentials are needed and no network
calls are made. Some AWS behaviour isn't modelled by moto (for example, parts of the credential
report). In those cases, test the pure evaluation function with hand-built input, as
`tests/test_credentials.py` does.

## Adding a check

1. **Name it** with a short, hyphenated ID describing what passes: `password-policy`,
   `securityhub-standards`.
2. **Place it** in the module that matches its area under `src/soc2_evidence/checks/`, or a new
   module if none fits. Define a `CHECK_ID` constant (or a distinct constant name if the module
   holds several checks).
3. **Split fetching from deciding.** Keep the AWS calls in one function and the PASS/FAIL logic in
   a pure function that takes plain data. The pure function is where most tests go.
4. **Use the helpers.** Regional checks should use the per-region helper in `regional.py` or
   `_across_regions` in `data_protection.py`, which already turn errors into failing regions with
   the error kept.
5. **Respect the context.** Read thresholds and regions from `Context`. If a threshold should be
   configurable, add it to `Context` and as a CLI option in `cli.py`.
6. **Register** the function in `checks/__init__.py`.
7. **Test** with moto:
   - an account that passes;
   - an account that fails, with the expected failing resources;
   - an API error, which must produce FAIL with the error in the evidence.
8. **Document** the check in the README (checks table, criteria table, IAM policy if it needs new
   permissions) and add a line under `Unreleased` in `CHANGELOG.md`.

## Coding style

- Python 3.11+, type hints on public functions.
- `ruff` for linting and formatting.
- Docstrings say what passes and why, especially where AWS defaults are surprising.

## Commit messages

- Imperative mood, capitalised, no trailing full stop: `Add IAM password policy check`.
- Subject under about 72 characters; explain the reasoning in the body.
- Call out changes to evidence file names or JSON structure: people archive these bundles.

## Pull request checklist

- [ ] `ruff check .`, `ruff format --check .` and `pytest` pass
- [ ] the check is read-only and keeps its evidence
- [ ] errors produce FAIL, not PASS
- [ ] README (checks, criteria, IAM permissions) and CHANGELOG are updated

## Reporting issues

Please include the command, the `soc2-evidence --version` output, and the relevant check's JSON
from the bundle with account IDs, ARNs and names removed.

## License

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
