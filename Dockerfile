# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/keensocd ./cmd/gateway && mkdir -p /out/data
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="Keensoc Edge Gateway" \
      org.opencontainers.image.source="https://github.com/MissionSquad/keensoc"
WORKDIR /app
COPY --from=builder --chown=65532:65532 /out/data /data
COPY --from=builder /out/keensocd /app/keensocd
COPY LICENSE /app/LICENSE
EXPOSE 4318 8443
USER nonroot:nonroot
ENTRYPOINT ["/app/keensocd"]
