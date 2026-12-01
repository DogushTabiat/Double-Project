"""Flask interface for the local network troubleshooting assistant."""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
import time
from collections import defaultdict, deque
from logging.handlers import RotatingFileHandler
from typing import Any

from flask import Flask, render_template, request

import config
from analysis import analyse
from diagnostics import CheckResult, dns_resolution, run_diagnostics

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
_request_times: defaultdict[str, deque[float]] = defaultdict(deque)
_rate_lock = threading.Lock()
_host_label = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_logger = logging.getLogger("network_troubleshooter")

if config.LOGGING_ENABLED:
    config.DIAGNOSTIC_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        config.DIAGNOSTIC_LOG_PATH, maxBytes=1_000_000, backupCount=2, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    _logger.addHandler(handler)
    _logger.setLevel(logging.INFO)
    _logger.propagate = False


def _valid_host(host: str) -> bool:
    """Accept an IP literal or a syntactically valid DNS name, not a URL."""
    candidate = host.strip()
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate or len(candidate) > 253:
        return False
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return all(_host_label.fullmatch(label) for label in candidate.split("."))


def _is_permitted_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.is_loopback:
        return True
    return any(address in ipaddress.ip_network(network) for network in config.ALLOWED_PRIVATE_NETWORKS)


def _target_is_permitted(host: str) -> tuple[bool, str]:
    """Allow explicit hosts and only private/loopback addresses by default."""
    candidate = host.strip().rstrip(".")
    if candidate.casefold() == "localhost":
        return True, ""
    if candidate.casefold() in {item.casefold() for item in config.EXTRA_PERMITTED_HOSTS}:
        return True, ""
    try:
        ipaddress.ip_address(candidate)
        if _is_permitted_address(candidate):
            return True, ""
        return False, "The target is outside the configured private and loopback address allowlist."
    except ValueError:
        pass

    resolved = dns_resolution(candidate, config.CHECK_TIMEOUT_SECONDS)
    addresses = resolved["details"].get("addresses", [])
    if not addresses:
        return False, "The hostname could not be resolved to check it against the allowlist."
    if not all(_is_permitted_address(address) for address in addresses):
        return False, "The hostname resolves outside the configured private and loopback address allowlist."
    return True, ""


def _rate_limit_exceeded(client: str) -> bool:
    now = time.monotonic()
    with _rate_lock:
        times = _request_times[client]
        while times and now - times[0] >= 60:
            times.popleft()
        if len(times) >= config.MAX_REQUESTS_PER_MINUTE:
            return True
        times.append(now)
        return False


def _error_page(message: str, status_code: int = 400) -> tuple[str, int]:
    return render_template("index.html", error=message), status_code


@app.get("/")
def index() -> str:
    return render_template("index.html")


@app.post("/diagnose")
def diagnose() -> Any:
    client = request.remote_addr or "unknown"
    if _rate_limit_exceeded(client):
        return _error_page(
            "Too many diagnostic requests. Please wait a minute before trying again.", 429
        )

    host = request.form.get("host", "").strip()
    port_text = request.form.get("port", "").strip()
    description = request.form.get("description", "").strip()
    scheme = request.form.get("scheme", "auto").strip().lower()
    permission_confirmed = request.form.get("permission_confirmed") == "on"

    if not permission_confirmed:
        return _error_page("Confirm that you have permission to test this target.")
    if not _valid_host(host):
        return _error_page("Enter a valid hostname or IP address (not a URL).")
    try:
        port = int(port_text)
    except ValueError:
        return _error_page("Port must be a whole number from 1 to 65535.")
    if not 1 <= port <= 65535:
        return _error_page("Port must be from 1 to 65535.")
    if len(description) > config.MAX_DESCRIPTION_LENGTH:
        return _error_page(
            f"Problem description must be no more than {config.MAX_DESCRIPTION_LENGTH} characters."
        )
    if scheme not in {"auto", "http", "https"}:
        return _error_page("Choose Auto, HTTP, or HTTPS.")

    permitted, reason = _target_is_permitted(host)
    if not permitted:
        return _error_page(
            f"Target not permitted: {reason} Add a specific authorised hostname to "
            "EXTRA_PERMITTED_HOSTS in config.py if required."
        )

    selected_scheme = None if scheme == "auto" else scheme
    try:
        check_results: list[CheckResult] = run_diagnostics(
            host,
            port,
            config.CHECK_TIMEOUT_SECONDS,
            selected_scheme,
        )
        diagnosis = analyse(check_results, description)
    except Exception as exc:
        app.logger.exception("Unexpected diagnostic failure")
        return _error_page(
            f"The diagnostic could not be completed ({type(exc).__name__}). Check the local application log.",
            500,
        )

    if config.LOGGING_ENABLED:
        safe_diagnosis = re.sub(r"[\r\n\t]+", " ", diagnosis["suggested_diagnosis"])[:240]
        safe_host = re.sub(r"[\r\n\t]+", "", host)[:253]
        _logger.info(
            "target=%s port=%d diagnosis=%s",
            safe_host,
            port,
            safe_diagnosis,
        )

    return render_template(
        "results.html",
        host=host,
        port=port,
        diagnosis=diagnosis,
        check_results=check_results,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
