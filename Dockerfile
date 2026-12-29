# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder

WORKDIR /src

ARG VERSION=0.1.0-dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/wirefuse ./cmd/wirefuse

# Prepare writable nonroot state directory (UID/GID 65532 matches distroless:nonroot).
RUN mkdir -p /var/lib/wirefuse/ca && chown -R 65532:65532 /var/lib/wirefuse && chmod 0700 /var/lib/wirefuse

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/wirefuse /usr/local/bin/wirefuse
COPY --from=builder --chown=65532:65532 /var/lib/wirefuse /var/lib/wirefuse

USER 65532:65532
WORKDIR /var/lib/wirefuse

EXPOSE 8080 8081

ENTRYPOINT ["/usr/local/bin/wirefuse"]
CMD ["serve", "-c", "/etc/wirefuse/policy.yaml", "--listen=0.0.0.0:8080", "--admin=127.0.0.1:8081", "--ca-dir=/var/lib/wirefuse/ca", "--audit=/var/lib/wirefuse/audit.jsonl", "--state=/var/lib/wirefuse/state.json"]
