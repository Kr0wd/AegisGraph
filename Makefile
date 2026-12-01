# Run from this folder. Needs: pip install -r backend/requirements-dev.txt; npm ci in frontend.
.RECIPEPREFIX = >
PY ?= python
.PHONY: test lint check
test:
> cd backend && $(PY) -m pytest -q
> cd frontend && npm test
lint:
> $(PY) -m ruff check backend
> cd frontend && npm run typecheck
# Everything CI runs, with a disposable pgvector database started and removed for you (needs Docker).
check:
> $(PY) scripts/check.py
