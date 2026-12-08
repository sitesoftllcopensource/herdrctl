.PHONY: test
# No network, cluster access, model calls or third-party Python dependencies.
test:
	python3 -m unittest discover -s tests -v
	python3 -m compileall -q container scripts tests
	sh -n container/codex
	git diff --check

.PHONY: diagrams-install diagrams diagrams-check
# Installation is explicit network access; render/check are offline.
diagrams-install:
	python3 scripts/diagrams.py install

diagrams:
	python3 scripts/diagrams.py render

diagrams-check:
	python3 scripts/diagrams.py check
