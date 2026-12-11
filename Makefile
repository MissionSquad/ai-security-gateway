.PHONY: test vet build docker-build

test:
	CGO_ENABLED=1 go test -race -v ./...

vet:
	CGO_ENABLED=0 go vet ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/ai-security-gateway ./cmd/gateway

docker-build:
	docker build -t ai-security-gateway:local .
