# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/ai-security-gateway ./cmd/gateway && mkdir -p /out/data
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder --chown=65532:65532 /out/data /data
COPY --from=builder /out/ai-security-gateway /app/ai-security-gateway
COPY LICENSE /app/LICENSE
EXPOSE 4318 8443
USER nonroot:nonroot
ENTRYPOINT ["/app/ai-security-gateway"]
