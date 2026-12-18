# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG VERSION=1.0.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/vaultwarden-mcp ./cmd/vaultwarden-mcp

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/vaultwarden-mcp /vaultwarden-mcp

USER nonroot:nonroot
EXPOSE 8080

ENV MCP_TRANSPORT=http \
    MCP_HTTP_ADDR=:8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/vaultwarden-mcp", "-healthcheck"]

ENTRYPOINT ["/vaultwarden-mcp"]
