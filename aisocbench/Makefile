.PHONY: build start test browser
build:
	docker compose build
start:
	docker compose up -d --wait
test:
	python -m pytest backend/tests
	python -m unittest discover -s tests
	python -m unittest discover -s ai-agents/tests
	npm --prefix workers test
	npm --prefix frontend test
browser:
	npm --prefix frontend run test:browser
