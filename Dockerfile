FROM golang:1.25-alpine AS builder

WORKDIR /src

# Install certificates for module download over TLS.
RUN apk add --no-cache ca-certificates git

# Bypass corporate proxy / TLS-inspection issues for Go modules.
ENV GONOSUMCHECK=* \
    GONOSUMDB=* \
    GOINSECURE=* \
    GOPROXY=direct

COPY go.mod go.sum ./
RUN go mod download

# Install swag for OpenAPI generation.
RUN go install github.com/swaggo/swag/cmd/swag@latest

COPY cmd ./cmd
COPY internal ./internal
COPY db ./db

RUN swag init -g cmd/profiler/main.go --parseInternal -o ./docs

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags="-s -w \
      -X profiler/internal/version.Version=${VERSION} \
      -X profiler/internal/version.Commit=${COMMIT} \
      -X profiler/internal/version.BuildTime=${BUILD_TIME}" \
    -o /out/profiler ./cmd/profiler

FROM alpine:3.21

WORKDIR /app

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S app \
    && adduser -S -G app app

COPY --from=builder /out/profiler /app/profiler
COPY --from=builder /src/docs/swagger.yaml /app/openapi.yaml
COPY --from=builder /src/internal/shared /app/internal/shared

ENV APP_ENV=production \
    PROFILER_HTTP_PORT=8080

USER app

ENTRYPOINT ["/app/profiler"]
