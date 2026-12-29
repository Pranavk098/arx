---
name: dockerfile-hardener
description: Hardens container images with distroless runtimes and least privilege.
---

# Dockerfile hardening guide

Reduce image attack surface by building in a dedicated stage and running a minimal runtime image without a shell or package manager.

## Procedure

1. Pin base images by tag and digest, and keep build tools out of the runtime stage.
2. Copy application artifacts with explicit ownership and set a numeric non-root user.
3. Remove development dependencies and set a read-only root filesystem in deployment policy.
4. Scan the built image and confirm no high-severity vulnerability remains unaccepted.

```dockerfile
FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/server /server
USER 65532:65532
ENTRYPOINT ["/server"]
```

## Notes

A hardened image still needs runtime controls; keep privileges, capabilities and mounted volumes minimal in the workload manifest.
