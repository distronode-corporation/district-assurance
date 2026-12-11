# SPDX-FileCopyrightText: Distronode Corporation
#
# SPDX-License-Identifier: Apache-2.0

# The reference server's demo UI (`npm run ui`) in a container, for trying District Assurance on a
# test host. Build it from the repository root of a release tag's checkout (the npm package does
# not hold examples/):
#
#   docker build -f examples/reference-server/Dockerfile -t district-assurance-demo .
#   docker run --rm -p 8787:8787 district-assurance-demo
#
# Fake adapters and made-up records only, and no secret in the image. A demo, not hardened for
# production (ROADMAP.md, M8). README.md in this directory, "Hosting the reference server", has the
# settings: behind a public name, also set PUBLIC_ORIGINS (and, behind a proxy, TRUST_PROXY_*).
#
# Node.js runs the TypeScript sources directly and the server has no runtime dependencies, so
# there is no install and no build step: the image is Node.js plus the sources it imports.
FROM node:24.22.3-alpine3.24@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5

WORKDIR /app
# Owned by root and read-only to the server's user: it writes nothing there (its stores are in
# memory, or with STORE_DIR in /data).
COPY package.json LICENSE NOTICE ./
COPY src/ src/
COPY examples/reference-server/src/ examples/reference-server/src/
COPY examples/reference-server/public/ examples/reference-server/public/

# The mount point for STORE_DIR (#203), owner-only and the server's user's: a volume mounted on it
# takes that owner and mode. Unused unless STORE_DIR=/data is set; empty in the image.
RUN mkdir -m 700 /data && chown node:node /data

# Every interface, as a container needs; the platform's PORT, when it sets one, wins over 8787.
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8787
USER node
EXPOSE 8787
# The health check reads HOST and PORT as the server does (hosting.ts, `hostingFromEnv`) and asks
# the address it bound (`selfBase`), so it answers for any setting the server accepts: every
# interface on 127.0.0.1, one address on that address, an empty PORT as 8787.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD ["node", "-e", "import('./examples/reference-server/src/hosting.ts').then(({ hostingFromEnv, selfBase }) => fetch(`${selfBase({ address: hostingFromEnv(process.env).host, port: hostingFromEnv(process.env).port })}/healthz`)).then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
CMD ["node", "examples/reference-server/src/ui.ts"]
