.PHONY: test
# No network, cluster access, model calls or third-party Python dependencies.
test:
	python3 -m unittest discover -s tests -v
	python3 -m compileall -q container scripts tests
	sh -n container/codex
	git diff --check
