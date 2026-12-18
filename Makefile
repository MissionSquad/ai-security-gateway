.PHONY: test vet build docker-build version

test:
	CGO_ENABLED=1 go test -race -v ./...

vet:
	CGO_ENABLED=0 go vet ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/keensocd ./cmd/gateway

docker-build:
	version=$$(make version) && docker build -t keensoc:local -t "keensoc:$$version" .

# Read the version reported by the gateway at enrollment and heartbeat.
version:
	@sed -nE 's/^var Version = "([0-9]+[.][0-9]+[.][0-9]+)"$$/\1/p' internal/paired/client.go | grep .
