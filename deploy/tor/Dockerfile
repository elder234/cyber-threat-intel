# Slim, bootstrap-aware Tor SOCKS proxy for Aegis's read-only dark-web collector.
# Exposed ONLY on the internal `aegis` compose network (zero published ports).
FROM alpine:3.20

RUN apk add --no-cache tor \
    && mkdir -p /var/log/tor \
    && chown -R tor:tor /var/log/tor /var/lib/tor

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER tor

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
