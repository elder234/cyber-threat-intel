# Headless Robin sidecar for Aegis.
# Upstream image supplies Tor, 16 onion search engines, and the LLM pipeline.
# We override the entrypoint so Streamlit never starts and only a small internal
# HTTP bridge is exposed (no published port, no Docker socket).
FROM apurvsg/robin:latest

COPY aegis_bridge.py /app/aegis_bridge.py
COPY entrypoint.sh /app/aegis_entrypoint.sh
RUN chmod 0644 /app/aegis_bridge.py && chmod 0755 /app/aegis_entrypoint.sh

EXPOSE 8502

ENTRYPOINT ["/app/aegis_entrypoint.sh"]
