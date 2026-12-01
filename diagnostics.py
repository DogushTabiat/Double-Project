"""Bounded, read-only network checks for Layers 3, 4, and 7."""

from __future__ import annotations

import base64
import ipaddress
import os
import queue
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from typing import Any, TypedDict

import requests


class CheckResult(TypedDict):
    """Consistent result shape shared by all diagnostic checks."""

    name: str
    layer: str
    status: str
    duration_ms: float
    details: dict[str, Any]
    raw_error: str | None


DEFAULT_TIMEOUT = 3.0
MAX_HTTP_BODY_BYTES = 1_000_000
KEY_HTTP_HEADERS = ("content-type", "server", "cache-control", "location")


def _result(
    name: str,
    layer: str,
    status: str,
    started: float,
    details: dict[str, Any] | None = None,
    raw_error: str | None = None,
) -> CheckResult:
    return {
        "name": name,
        "layer": layer,
        "status": status,
        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        "details": details or {},
        "raw_error": raw_error,
    }


def _timed_getaddrinfo(host: str, timeout: float) -> list[tuple[Any, ...]]:
    """Run the system resolver in a daemon thread because getaddrinfo has no timeout."""
    result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def resolve() -> None:
        try:
            result_queue.put((True, socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)))
        except Exception as exc:  # Resolver errors vary by platform.
            result_queue.put((False, exc))

    threading.Thread(target=resolve, daemon=True).start()
    try:
        succeeded, result = result_queue.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError(f"DNS resolution exceeded {timeout:g} seconds") from exc
    if not succeeded:
        raise result
    return result


def dns_resolution(host: str, timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    """Resolve a host name (Layer 7 naming service) and report unique IP addresses."""
    started = time.perf_counter()
    try:
        records = _timed_getaddrinfo(host, timeout)
        addresses = list(dict.fromkeys(record[4][0] for record in records))
        if not addresses:
            return _result("DNS resolution", "Layer 7", "fail", started, raw_error="No addresses returned")
        return _result(
            "DNS resolution", "Layer 7", "pass", started, {"hostname": host, "addresses": addresses}
        )
    except Exception as exc:
        return _result(
            "DNS resolution",
            "Layer 7",
            "fail",
            started,
            {"hostname": host},
            f"{type(exc).__name__}: {exc}",
        )


def connectivity_ping(host: str, timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    """Send one ICMP echo request (Layer 3); failure is advisory because ICMP may be blocked."""
    started = time.perf_counter()
    timeout_ms = max(1, int(timeout * 1000))
    if sys.platform == "win32":
        command = ["ping", "-n", "1", "-w", str(timeout_ms), host]
    else:
        command = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout + 1,
            check=False,
        )
        output = f"{completed.stdout}\n{completed.stderr}"
        latency_match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE)
        latency_ms = float(latency_match.group(1)) if latency_match else None
        reachable = completed.returncode == 0
        output_lower = output.casefold()
        explicitly_unreachable = any(
            marker in output_lower
            for marker in (
                "destination host unreachable",
                "destination net unreachable",
                "network is unreachable",
                "no route to host",
            )
        )
        return _result(
            "Connectivity (ping)",
            "Layer 3",
            "pass" if reachable else "warn",
            started,
            {
                "reachable": reachable,
                "latency_ms": latency_ms,
                "host_unreachable": explicitly_unreachable,
                "note": "A failed ping is not conclusive; ICMP may be blocked.",
            },
            None if reachable else f"Ping exited with code {completed.returncode}",
        )
    except FileNotFoundError as exc:
        return _result(
            "Connectivity (ping)",
            "Layer 3",
            "warn",
            started,
            {"reachable": None, "note": "The system ping utility is unavailable."},
            f"{type(exc).__name__}: {exc}",
        )
    except subprocess.TimeoutExpired as exc:
        return _result(
            "Connectivity (ping)",
            "Layer 3",
            "warn",
            started,
            {"reachable": False, "latency_ms": None, "note": "ICMP may be blocked."},
            f"{type(exc).__name__}: ping exceeded {timeout + 1:g} seconds",
        )
    except Exception as exc:
        return _result(
            "Connectivity (ping)",
            "Layer 3",
            "warn",
            started,
            {"reachable": None},
            f"{type(exc).__name__}: {exc}",
        )


def tcp_port_check(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    """Attempt a single TCP connection (Layer 4), distinguishing refusal from timeout."""
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return _result(
            "TCP port",
            "Layer 4",
            "pass",
            started,
            {"state": "open", "connect_time_ms": elapsed_ms, "host": host, "port": port},
        )
    except ConnectionRefusedError as exc:
        return _result(
            "TCP port",
            "Layer 4",
            "fail",
            started,
            {"state": "closed", "host": host, "port": port},
            f"{type(exc).__name__}: {exc}",
        )
    except (socket.timeout, TimeoutError) as exc:
        return _result(
            "TCP port",
            "Layer 4",
            "warn",
            started,
            {"state": "filtered_or_timeout", "host": host, "port": port},
            f"{type(exc).__name__}: {exc}",
        )
    except OSError as exc:
        error_code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
        state = "filtered_or_timeout" if error_code in {10060, 110} else "error"
        return _result(
            "TCP port",
            "Layer 4",
            "warn" if state != "error" else "fail",
            started,
            {
                "state": state,
                "host": host,
                "port": port,
                "error_code": error_code,
            },
            f"{type(exc).__name__}: {exc}",
        )
    except Exception as exc:
        return _result(
            "TCP port",
            "Layer 4",
            "fail",
            started,
            {"state": "error", "host": host, "port": port},
            f"{type(exc).__name__}: {exc}",
        )


def _format_host_for_url(host: str) -> str:
    try:
        if isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
            return f"[{host}]"
    except ValueError:
        pass
    return host


def http_check(
    host: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
    scheme: str | None = None,
    path: str = "/",
) -> CheckResult:
    """Request one HTTP(S) URL (Layer 7), collecting status, redirects, headers, and body size."""
    started = time.perf_counter()
    selected_scheme = scheme or ("https" if port == 443 else "http")
    if selected_scheme not in {"http", "https"}:
        return _result(
            "HTTP(S) response", "Layer 7", "fail", started, raw_error="Scheme must be http or https"
        )
    if not path.startswith("/") or "://" in path or "\r" in path or "\n" in path:
        return _result(
            "HTTP(S) response", "Layer 7", "fail", started, raw_error="Path must be a local URL path"
        )
    default_port = 443 if selected_scheme == "https" else 80
    port_part = "" if port == default_port else f":{port}"
    url = f"{selected_scheme}://{_format_host_for_url(host)}{port_part}{path}"
    try:
        with requests.get(
            url,
            timeout=(timeout, timeout),
            allow_redirects=True,
            verify=True,
            stream=True,
            headers={"User-Agent": "LocalNetworkTroubleshooter/1.0"},
        ) as response:
            body_bytes = 0
            truncated = False
            for chunk in response.iter_content(chunk_size=16_384):
                if not chunk:
                    continue
                remaining = MAX_HTTP_BODY_BYTES - body_bytes
                body_bytes += min(len(chunk), remaining)
                if len(chunk) > remaining or body_bytes >= MAX_HTTP_BODY_BYTES:
                    truncated = True
                    break
            redirects = [
                {"status_code": item.status_code, "url": item.url}
                for item in response.history
            ]
            headers = {
                key: response.headers[key]
                for key in KEY_HTTP_HEADERS
                if key in response.headers
            }
            status_code = response.status_code
            details = {
                "url": url,
                "status_code": status_code,
                "response_time_ms": round((time.perf_counter() - started) * 1000, 2),
                "redirect_chain": redirects,
                "final_url": response.url,
                "headers": headers,
                "content_size_bytes": body_bytes,
                "content_size_truncated": truncated,
            }
            status = "pass" if 200 <= status_code < 400 else "fail"
            return _result("HTTP(S) response", "Layer 7", status, started, details)
    except requests.exceptions.TooManyRedirects as exc:
        return _result(
            "HTTP(S) response",
            "Layer 7",
            "fail",
            started,
            {"url": url, "redirect_loop": True},
            f"{type(exc).__name__}: {exc}",
        )
    except requests.exceptions.Timeout as exc:
        return _result(
            "HTTP(S) response",
            "Layer 7",
            "fail",
            started,
            {"url": url, "timed_out": True},
            f"{type(exc).__name__}: {exc}",
        )
    except requests.exceptions.SSLError as exc:
        return _result(
            "HTTP(S) response",
            "Layer 7",
            "fail",
            started,
            {"url": url, "tls_error": True},
            f"{type(exc).__name__}: {exc}",
        )
    except requests.exceptions.ConnectionError as exc:
        return _result(
            "HTTP(S) response",
            "Layer 7",
            "fail",
            started,
            {"url": url},
            f"{type(exc).__name__}: {exc}",
        )
    except requests.exceptions.RequestException as exc:
        return _result(
            "HTTP(S) response",
            "Layer 7",
            "fail",
            started,
            {"url": url},
            f"{type(exc).__name__}: {exc}",
        )
    except Exception as exc:
        return _result(
            "HTTP(S) response",
            "Layer 7",
            "fail",
            started,
            {"url": url},
            f"{type(exc).__name__}: {exc}",
        )


def _certificate_expiry(certificate: dict[str, Any]) -> str | None:
    not_after = certificate.get("notAfter")
    if not not_after:
        return None
    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return expiry.isoformat()


def _decode_peer_certificate(der_certificate: bytes) -> dict[str, Any] | None:
    """Decode peer certificate metadata through CPython's bundled OpenSSL helper."""
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return None
    pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(der_certificate).decode("ascii")
        + "-----END CERTIFICATE-----\n"
    )
    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", suffix=".pem", delete=False) as handle:
            handle.write(pem)
            temporary_path = handle.name
        return decoder(temporary_path)
    except (OSError, ValueError, ssl.SSLError):
        return None
    finally:
        if temporary_path:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass


def _certificate_matches_hostname(certificate: dict[str, Any], hostname: str) -> bool:
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        dns_names = [
            value.casefold().rstrip(".")
            for kind, value in certificate.get("subjectAltName", ())
            if kind == "DNS"
        ]
        if not dns_names:
            dns_names = [
                value.casefold().rstrip(".")
                for group in certificate.get("subject", ())
                for key, value in group
                if key == "commonName"
            ]
        target = hostname.casefold().rstrip(".")
        for pattern in dns_names:
            if pattern == target:
                return True
            if pattern.startswith("*.") and target.endswith(pattern[1:]):
                prefix = target[: -len(pattern[1:])]
                if prefix and "." not in prefix:
                    return True
        return False
    return any(
        kind == "IP Address" and ipaddress.ip_address(value) == address
        for kind, value in certificate.get("subjectAltName", ())
    )


def tls_check(host: str, port: int = 443, timeout: float = DEFAULT_TIMEOUT) -> CheckResult:
    """Inspect TLS trust, hostname, expiry, and protocol (Layer 7 security)."""
    started = time.perf_counter()
    server_hostname = host
    try:
        ipaddress.ip_address(host)
        server_hostname = host
    except ValueError:
        pass

    verification_error: str | None = None
    certificate: dict[str, Any] | None = None
    protocol: str | None = None
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            raw_socket.settimeout(timeout)
            with context.wrap_socket(raw_socket, server_hostname=server_hostname) as tls_socket:
                certificate = tls_socket.getpeercert()
                protocol = tls_socket.version()
    except ssl.SSLCertVerificationError as exc:
        verification_error = f"{type(exc).__name__}: {exc}"
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as raw_socket:
                raw_socket.settimeout(timeout)
                with context.wrap_socket(raw_socket, server_hostname=server_hostname) as tls_socket:
                    der_certificate = tls_socket.getpeercert(binary_form=True)
                    certificate = _decode_peer_certificate(der_certificate) or {}
                    protocol = tls_socket.version()
        except Exception as inspect_exc:
            return _result(
                "TLS certificate",
                "Layer 7",
                "fail",
                started,
                {"valid": False, "verified": False, "protocol": None},
                f"{verification_error}; certificate inspection failed: "
                f"{type(inspect_exc).__name__}: {inspect_exc}",
            )
    except Exception as exc:
        return _result(
            "TLS certificate",
            "Layer 7",
            "fail",
            started,
            {"valid": False, "protocol": None},
            f"{type(exc).__name__}: {exc}",
        )

    if certificate is None:
        return _result("TLS certificate", "Layer 7", "fail", started, raw_error="No peer certificate received")

    subject = certificate.get("subject", ())
    issuer = certificate.get("issuer", ())
    error_text = (verification_error or "").casefold()
    self_signed = bool(subject and issuer and subject == issuer) or "self-signed" in error_text
    try:
        expiry = _certificate_expiry(certificate)
        expired = bool(
            expiry
            and datetime.fromisoformat(expiry).replace(tzinfo=timezone.utc) < datetime.now(timezone.utc)
        )
    except (ValueError, TypeError) as exc:
        expiry = None
        expired = False
        verification_error = verification_error or f"Could not parse certificate expiry: {exc}"

    hostname_mismatch = False
    if verification_error and ("hostname" in error_text or "doesn't match" in error_text):
        hostname_mismatch = True
    if certificate and not _certificate_matches_hostname(certificate, server_hostname):
        hostname_mismatch = True

    details = {
        "valid": not bool(verification_error) and not expired,
        "verified": verification_error is None,
        "expires_at": expiry,
        "expired": expired,
        "hostname": server_hostname,
        "hostname_mismatch": hostname_mismatch,
        "self_signed": self_signed,
        "untrusted_issuer": bool(
            verification_error and not expired and not hostname_mismatch and not self_signed
        ),
        "protocol": protocol,
    }
    if verification_error:
        raw_error = verification_error
    else:
        raw_error = None
    status = "pass" if details["valid"] else "fail"
    return _result("TLS certificate", "Layer 7", status, started, details, raw_error)


def run_diagnostics(
    host: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
    scheme: str | None = None,
    path: str = "/",
) -> list[CheckResult]:
    """Run one set of checks against a single host and port."""
    results = [
        dns_resolution(host, timeout),
        connectivity_ping(host, timeout),
        tcp_port_check(host, port, timeout),
    ]
    selected_scheme = scheme or ("https" if port == 443 else "http")
    results.append(http_check(host, port, timeout, selected_scheme, path))
    if selected_scheme == "https":
        results.append(tls_check(host, port, timeout))
    return results
