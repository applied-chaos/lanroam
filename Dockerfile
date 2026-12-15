# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X github.com/applied-chaos/lanroam/internal/version.Version=$VERSION" \
    -o /out/app ./cmd/lanroam-bridge

# Runs as root: the Bridge configures WireGuard and VXLAN on the host network.
FROM gcr.io/distroless/static AS bridge
COPY --from=build /out/app /app
ENTRYPOINT ["/app"]
