# Contributing

Thank you for helping. Keep it simple. Use plain words and short sentences.

## How to run the tests

Install Python 3.12, then run these commands in the project folder:

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -r requirements-dev.txt
python -m pytest -q
```

On Linux or macOS, use `.venv/bin/activate` in place of `.venv\Scripts\activate`.

All tests must pass before you submit a change. The live Postgres test is skipped unless PG_TEST_URL is set. That is normal.

## How to submit a change

1. Make one small change at a time.
2. Run the tests and fix what fails.
3. Do not change the verified numbers in the README unless you checked them again.
4. Keep Python files free of comments and blank lines, as the rest of the code is.
5. Do not use the em dash character anywhere. Use commas or full stops instead.
6. Open a pull request. Say what you changed, why, and what the tests showed.
