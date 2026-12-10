---
name: docker-hardening
description: Hardening checklist for container images.
---

# Docker hardening

- Use a pinned, minimal base image by digest.
- Run as a non-root user.
- Drop all capabilities and add back only what is needed.
- Keep build tools out of the runtime stage with a multi-stage build.

```dockerfile
FROM node:24-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000 AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .

FROM gcr.io/distroless/nodejs24-debian12
COPY --from=build /app /app
USER 10001
CMD ["/app/server.js"]
```
