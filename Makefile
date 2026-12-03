.PHONY: check test smoke

# Everything, in the order a reviewer would want to see it fail.
check: test smoke

test:
	python3 -m unittest discover -s tests -v

smoke:
	python3 tests/smoke_run.py
