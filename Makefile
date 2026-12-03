.PHONY: check test smoke line

# Everything, in the order a reviewer would want to see it fail.
check: test line smoke

test:
	python3 -m unittest discover -s tests -v

line:
	python3 linecheck.py

smoke:
	python3 tests/smoke_run.py
