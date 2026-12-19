test:
	python3 -m pytest -q

lint:
	ruff check .

serve:
	FLASK_DEBUG=1 python3 -m flask --app tallycairn run --host 0.0.0.0 --port 5000

IMAGE ?= tallycairn
TAG ?= $(shell git rev-parse --short HEAD)

image:
	docker build -t $(IMAGE):$(TAG) -t $(IMAGE):dev .

image-test: image
	docker run --rm $(IMAGE):$(TAG) python3 -m pytest -q
