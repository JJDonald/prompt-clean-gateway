ARG GO_IMAGE=golang:1.25-alpine
FROM ${GO_IMAGE} AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=0.1.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/prompt-clean-gateway ./cmd/gateway

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -u 10001 -H gateway

WORKDIR /app
COPY --from=builder /out/prompt-clean-gateway /usr/local/bin/prompt-clean-gateway

USER 10001
ENV CLEAN_GW_CONFIG=/app/configs/config.json

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:22131/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/prompt-clean-gateway"]
