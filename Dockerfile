# syntax=docker/dockerfile:1.7

# ---- build stage ----
FROM golang:1.25-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS="-trimpath"

# Cache module downloads.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags "-s -w" -o /out/webightwatch ./cmd/webightwatch

# ---- runtime ----
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/webightwatch /app/webightwatch
USER nonroot:nonroot
EXPOSE 8088
ENV WW_HTTP_ADDR=0.0.0.0:8088
ENTRYPOINT ["/app/webightwatch"]
