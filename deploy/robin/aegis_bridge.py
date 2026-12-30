"""Thin internal HTTP bridge over Robin's own modules for Aegis CTI.

Runs inside the Robin container on the internal `aegis` network only (no host
ports, no Streamlit, no Docker socket). Robin supplies Tor bootstrap, 16 onion
search engines, capped Tor fetches, abuse filtering, and the LLM pipeline.

Safety boundaries:
  * All onion fetches stay on Robin's Tor SOCKS proxy; model calls go direct.
  * `/search` and `/investigate` never return raw scraped page text (`inv.scraped`).
  * Every untrusted string is scrubbed of control/invisible characters and
    bounded before it leaves the bridge. Aegis's API applies redaction on ingest.
  * Health never invokes the LLM (which would spend a paid API call); `?llm=1`
    is an explicit opt-in probe.
"""

import hmac
import json
import os
import re
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import config
import health
import llm_utils
import pipeline
import prompts
import search
from config import RobinConfig, redact_secrets
from scrape import scrub_untrusted_text

CFG = RobinConfig.from_env()
TOKEN = os.environ.get("ROBIN_BRIDGE_TOKEN", "").strip()
PORT = int(os.environ.get("ROBIN_BRIDGE_PORT", "8502") or "8502")
MAX_BODY = 8 * 1024
# One investigation at a time keeps Tor + LLM memory inside the 384 MiB cap.
INVESTIGATE_LOCK = __import__("threading").Lock()

MAX_QUERY = 200
MAX_SUMMARY = 12_000
MAX_SOURCES = 100


def clean(text, limit=500):
    """Strip configured secrets, scrub control/invisible chars, bound length."""
    if not text:
        return ""
    safe = redact_secrets(str(text), CFG)
    return scrub_untrusted_text(safe)[:limit].strip()


def safe_error(exc):
    """Never echo an API key or full stack trace back to the API."""
    return redact_secrets(str(exc), CFG)[:200]


def selected_model(models):
    wanted = os.environ.get("ROBIN_MODEL", "").strip()
    if wanted:
        for m in models:
            if m.lower() == wanted.lower():
                return m
        return None
    return models[0] if models else None


def model_summary(probe=False):
    try:
        models = llm_utils.get_model_choices(CFG)
    except Exception as exc:
        return {"status": "error", "model": None, "provider": None, "error": safe_error(exc)}
    model = selected_model(models)
    if not model:
        return {"status": "none", "model": None, "provider": None, "error": None}
    info = {"status": "configured", "model": clean(model, 120), "provider": None, "error": None}
    try:
        resolved = llm_utils.resolve_model_config(model, CFG)
        if resolved:
            info["provider"] = clean(resolved.get("class", "").__name__ if isinstance(resolved.get("class"), type) else str(resolved.get("class")), 60)
        if probe:
            result = health.check_llm_health(model, CFG)
            info["status"] = result.get("status", "down")
            info["error"] = clean(result.get("error"), 200) or None
    except Exception as exc:
        info["error"] = safe_error(exc)
        if probe:
            info["status"] = "down"
    return info


def do_health(params):
    tor = health.check_tor_proxy()
    tor_out = {
        "status": tor.get("status", "down"),
        "latency_ms": tor.get("latency_ms"),
        "error": clean(tor.get("error"), 200) or None,
    }
    out = {
        "bridge": "up",
        "tor": tor_out,
        "llm": model_summary(probe=params.get("llm", ["0"])[0] in ("1", "true")),
        "engines": None,
    }
    if params.get("engines", ["0"])[0] in ("1", "true"):
        engines = health.check_search_engines(max_workers=8)
        out["engines"] = {
            "up": sum(1 for e in engines if e.get("status") == "up"),
            "total": len(engines),
            "items": [
                {"name": clean(e.get("name"), 60), "status": clean(e.get("status"), 20)}
                for e in engines
            ],
        }
    return 200, out


def do_search(body):
    query = clean(body.get("query"), MAX_QUERY)
    if not query:
        return 400, {"error": "bad_request", "message": "query is required (1-200 chars)"}
    tor = health.check_tor_proxy()
    if tor.get("status") != "up":
        return 503, {"error": "tor_unavailable", "message": "Tor is not bootstrapped yet"}

    try:
        outcome = search.get_search_results_detailed(query, max_workers=5, per_host_limit=10)
    except Exception as exc:
        return 502, {"error": "search_failed", "message": safe_error(exc)}

    raw_stats = outcome.get("stats", {})
    results = [
        {"title": clean(r.get("title"), 300), "link": clean(r.get("link"), 500)}
        for r in outcome.get("results", [])[:MAX_SOURCES]
        if clean(r.get("link"), 500).startswith("http")
    ]
    stats = {
        "engines_queried": int(raw_stats.get("engines_queried", 0)),
        "engines_answered": int(raw_stats.get("engines_answered", 0)),
        "engines_empty": int(raw_stats.get("engines_empty", 0)),
        "engines_failed": int(raw_stats.get("engines_failed", 0)),
        "results_kept": int(raw_stats.get("results_kept", len(results))),
        "distinct_hosts": int(raw_stats.get("distinct_hosts", 0)),
    }
    return 200, {
        "status": "engines_unreachable" if search.engines_unreachable(raw_stats) else "ok",
        "query": query,
        "results": results,
        "stats": stats,
    }


def do_investigate(body):
    query = clean(body.get("query"), MAX_QUERY)
    if not query:
        return 400, {"error": "bad_request", "message": "query is required (1-200 chars)"}
    tor = health.check_tor_proxy()
    if tor.get("status") != "up":
        return 503, {"error": "tor_unavailable", "message": "Tor is not bootstrapped yet"}

    models = llm_utils.get_model_choices(CFG)
    model = selected_model(models)
    if not model:
        return 503, {"error": "llm_unavailable", "message": "No LLM model configured"}

    preset = clean(body.get("preset"), 40) or CFG.default_preset
    if preset not in prompts.PRESETS:
        return 400, {"error": "bad_request", "message": "unknown preset"}

    def depth(key, default, lo, hi):
        try:
            return max(lo, min(hi, int(body.get(key, default))))
        except (TypeError, ValueError):
            return default

    max_results = depth("max_results", min(CFG.default_max_results, 50), 10, 100)
    max_scrape = depth("max_scrape", min(CFG.default_max_scrape, 10), 3, 20)
    threads = depth("threads", min(CFG.default_threads, 4), 1, 8)

    if not INVESTIGATE_LOCK.acquire(blocking=False):
        return 429, {"error": "busy", "message": "Another investigation is running"}
    try:
        inv = pipeline.run_investigation(
            CFG,
            query,
            model,
            preset=preset,
            max_results=max_results,
            max_scrape=max_scrape,
            content_chars=min(CFG.default_content_chars, 8000),
            threads=threads,
            save=False,  # Aegis owns persistence; never keep raw scraped text.
        )
    except pipeline.PipelineError as exc:
        return 502, {"error": "pipeline_failed", "stage": clean(exc.stage, 40), "message": safe_error(exc)}
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        return 502, {"error": "investigation_failed", "message": safe_error(exc)}
    finally:
        INVESTIGATE_LOCK.release()

    raw_stats = inv.search_stats or {}
    stats = {
        "engines_queried": int(raw_stats.get("engines_queried", 0)),
        "engines_answered": int(raw_stats.get("engines_answered", 0)),
        "engines_empty": int(raw_stats.get("engines_empty", 0)),
        "engines_failed": int(raw_stats.get("engines_failed", 0)),
        "results_kept": int(raw_stats.get("results_kept", len(inv.results or []))),
        "distinct_hosts": int(raw_stats.get("distinct_hosts", 0)),
    }
    return 200, {
        "status": clean(inv.status, 40),
        "query": clean(inv.query, MAX_QUERY),
        "refined_query": clean(inv.refined, MAX_QUERY),
        "model": clean(inv.model, 120),
        "preset": clean(inv.preset, 40),
        "summary": clean(inv.summary, MAX_SUMMARY),
        # Only cited titles/links — never inv.scraped (raw page bodies).
        "sources": [
            {"title": clean(s.get("title"), 300), "link": clean(s.get("link"), 500)}
            for s in (inv.filtered or [])[:MAX_SOURCES]
        ],
        "pivots": [clean(p, 200) for p in (inv.pivots or [])[:10]],
        "search_stats": stats,
    }


class BridgeHandler(BaseHTTPRequestHandler):
    server_version = "AegisRobinBridge/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("bridge: " + (fmt % args) + "\n")

    def _authorized(self):
        if not TOKEN:
            return True
        got = self.headers.get("X-Aegis-Bridge-Token", "")
        return hmac.compare_digest(got, TOKEN)

    def _send(self, status, payload):
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            status, payload = do_health(parse_qs(parsed.query))
            return self._send(status, payload)
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        parsed = urlparse(self.path)
        if parsed.path not in ("/search", "/investigate"):
            return self._send(404, {"error": "not_found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._send(400, {"error": "bad_request"})
        if length < 0 or length > MAX_BODY:
            return self._send(413, {"error": "payload_too_large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("body must be an object")
        except (ValueError, UnicodeDecodeError):
            return self._send(400, {"error": "bad_request"})
        status, payload = do_search(body) if parsed.path == "/search" else do_investigate(body)
        return self._send(status, payload)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), BridgeHandler).serve_forever()
