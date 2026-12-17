# ==============================================================================
# BUILDER STAGE - Compiles production binary
# ==============================================================================
# Runs on the build machine's own architecture and cross-compiles for the target
# platform, so an Apple Silicon laptop produces a native arm64 image instead of an
# amd64 binary run under QEMU emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS builder

WORKDIR /app

ARG TARGETOS
ARG TARGETARCH

# Install dependencies first for better layer caching.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . ./

# -buildvcs=false: Disable VCS stamping
# -s -w: Omit symbol table and DWARF
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
    -buildvcs=false \
    -ldflags "-s -w -extldflags '-static'" \
    -o /go/bin/app \
    ./cmd

# ==============================================================================
# PRODUCTION STAGE - Minimal distroless runtime
# ==============================================================================
FROM gcr.io/distroless/static-debian12:nonroot AS production

COPY --from=builder /go/bin/app /app
COPY --from=builder /app/config.yaml /etc/percival/config.yaml

# Mount your own file over this one, or point CONFIG_FILE somewhere else.
ENV CONFIG_FILE=/etc/percival/config.yaml

EXPOSE 8080

# Run as non-root user (provided by distroless nonroot image), UID 65532
ENTRYPOINT ["/app"]
