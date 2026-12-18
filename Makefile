.PHONY: run test check
run:
	python3 php_probe.py --url "$$URL"
test:
	python3 -m unittest discover -s tests -v
check:
	python3 -m py_compile php_probe.py tests/test_php_probe.py
