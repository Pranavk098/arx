# Workload + gateway image for transparent-egress runs.
#
# One image, two roles:
#   gateway   `entrypoint.sh capture` as root: loads /run/netd/rules.nft with nft (fail-closed), then
#             drops to `netd` (10002) with zero capabilities and serves the transparent TCP/DNS gateway.
#   workload  default role, as `dev` (10001): proxy env scrubbed, joins the gateway's network namespace.
#
# Build: docker build -t <tag> deploy/docker/clean-room
FROM node:24-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables iproute2 util-linux git ca-certificates ripgrep bash \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 dev \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /home/dev --shell /bin/bash dev \
 && groupadd --gid 10002 netd \
 && useradd --uid 10002 --gid 10002 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin netd

# libexec dir: traverse-only for non-root (0711) so the workload can run the entrypoint but cannot list
# the directory; the gateway source itself is root-only (0700) and reaches node on a root-opened stdin.
COPY entrypoint.sh transparent-proxy.mjs /usr/local/libexec/netd/
RUN chown -R root:root /usr/local/libexec/netd \
 && chmod 0711 /usr/local/libexec/netd \
 && chmod 0755 /usr/local/libexec/netd/entrypoint.sh \
 && chmod 0700 /usr/local/libexec/netd/transparent-proxy.mjs \
 && install -d -o netd -g netd -m 0750 /run/netd

ENTRYPOINT ["/usr/local/libexec/netd/entrypoint.sh"]
CMD ["bash"]
