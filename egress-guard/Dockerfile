# egress-guard: DNS-driven egress allowlist for the ARTEX network.
# Runs in the host network namespace (network_mode: host) with NET_ADMIN to manage
# an ipset + iptables rules in the DOCKER-USER chain. See README.md.
# basewarden passes its Alpine 3.25 base; a plain build uses the same line.
ARG ALPINE_BASE=alpine:3.25
FROM ${ALPINE_BASE}
RUN apk add --no-cache dnsmasq iptables ipset bash tini
COPY entrypoint.sh /usr/local/bin/egress-guard
RUN chmod +x /usr/local/bin/egress-guard
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/egress-guard"]
