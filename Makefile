install:
	python -m venv .venv
	.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
run:
	python -m uvicorn backend:app --reload
test:
	python -m pytest -q
retrain:
	python -m retrain
tail:
	python -m tail_logs sample_logs/access.log
lint:
	python -m py_compile *.py
