.PHONY: install dev test lint demo report clean docker

install:
	python -m pip install --upgrade pip
	pip install -r requirements.txt
	pip install -e .

dev: install
	pip install ruff pytest

test:
	pytest -q

lint:
	ruff check agentpwn demo_lab tests

demo:
	python -m agentpwn.cli --demo --export-svg demo_output.svg

report: demo
	@echo "Open audit_report.html in your browser"

docker:
	docker build -t agentpwn .
	docker run --rm -v "$$PWD:/out" agentpwn --demo --output /out/audit_report.html

clean:
	rm -rf build/ dist/ *.egg-info .pytest_cache .ruff_cache
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	rm -f audit_report.html demo_output.svg
