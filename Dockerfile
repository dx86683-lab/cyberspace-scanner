# Multi-stage, pure-Go (CGO_ENABLED=0), non-root production image with minimal CAP_NET_RAW capability.
FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/scanner ./cmd/scanner

FROM alpine:3.21
RUN apk add --no-cache ca-certificates \
    && apk add --no-cache --virtual .cap-deps libcap \
    && addgroup -g 10001 -S scanner \
    && adduser -u 10001 -S -G scanner scanner \
    && mkdir -p /app/data /app/templates \
    && chown -R scanner:scanner /app

WORKDIR /app
COPY --from=builder /out/scanner /usr/local/bin/scanner
COPY --chown=scanner:scanner templates /app/templates

# Grant only CAP_NET_RAW for Linux AF_PACKET SYN scanning without running as root, then remove libcap.
RUN setcap cap_net_raw+ep /usr/local/bin/scanner \
    && apk del .cap-deps

USER 10001:10001
EXPOSE 8088 19100
ENTRYPOINT ["/usr/local/bin/scanner"]
CMD ["serve", "--listen=0.0.0.0:8088", "--data=/app/data/assets.jsonl", "--events=/app/data/events.jsonl", "--templates=/app/templates"]
