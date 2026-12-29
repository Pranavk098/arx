---
name: docker-multi-stage
description: Guides multi-stage Dockerfile builds that ship only runtime artifacts.
---

# Multi-stage container builds

Split dependency installation, compilation and runtime into separate container stages so the final image carries no build toolchain.

## Workflow

1. Name each stage with AS so later stages can copy artifacts by name.
2. Run dependency installation before copying application source to keep layer caching effective.
3. Copy only the compiled output and production dependencies into the distroless runtime stage.
4. Pin the base image tag and run the container as a non-root numeric user.

```dockerfile
FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM gcr.io/distroless/nodejs24-debian12
WORKDIR /app
COPY --from=build /app/dist ./dist
COPY --from=build /app/node_modules ./node_modules
USER 10001
CMD ["dist/server.js"]
```

## Notes

Verify the final image with an image history inspection and confirm no compiler or package manager binary remains.
