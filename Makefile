run:
	python3 php_probe.py --url "$$URL"

test:
	python3 tests/test_php_probe.py

check:
	python3 -m py_compile php_probe.py tests/test_php_probe.py
	@echo ok
