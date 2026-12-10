BIN     := awg3panel
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOENV   := GOOS=linux GOARCH=amd64 CGO_ENABLED=0

.PHONY: test vet build build-readonly build-setup bundle vendor clean all

all: test build

# Private portable Linux bundle; Docker runs only on the trusted build host.
bundle:
	docker build --build-arg VERSION="$(VERSION)" -f deploy/Dockerfile.build --target artifact --output type=local,dest=dist .

test:
	go test -mod=vendor ./... -count=1
	go test -mod=vendor -tags readonly ./... -count=1
	node --test internal/web/assets/console.test.mjs
	python3 -B -m unittest deploy/tests/test_keenetic_tune_bridge.py

vet:
	go vet -mod=vendor ./...
	go vet -mod=vendor -tags readonly ./...

# Полная сборка: умеет и читать, и писать.
build:
	$(GOENV) go build -mod=vendor -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BIN) ./cmd/awg3panel

# Сборка этапа A: обработчиков мутаций в бинаре физически нет.
build-readonly:
	$(GOENV) go build -mod=vendor -trimpath -tags readonly -ldflags "$(LDFLAGS)" \
		-o dist/$(BIN)-readonly ./cmd/awg3panel

build-setup:
	$(GOENV) go build -mod=vendor -trimpath -ldflags "$(LDFLAGS)" -o dist/awg3setup ./cmd/awg3setup

vendor:
	go mod tidy
	go mod vendor

clean:
	rm -rf dist
