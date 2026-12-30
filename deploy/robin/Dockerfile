# Headless Robin sidecar for Aegis.
# Upstream image supplies Tor, 16 onion search engines, and the LLM pipeline.
# We override the entrypoint so Streamlit never starts and only a small internal
# HTTP bridge is exposed (no published port, no Docker socket).
# Upstream runs as USER robin (uid 1000), so COPY sets ownership/mode directly —
# a RUN chmod would fail because the copied files are root-owned.
FROM apurvsg/robin:latest

COPY --chown=robin:robin --chmod=0644 aegis_bridge.py /app/aegis_bridge.py
COPY --chown=robin:robin --chmod=0755 entrypoint.sh /app/aegis_entrypoint.sh

EXPOSE 8502

ENTRYPOINT ["/app/aegis_entrypoint.sh"]
