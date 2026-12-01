"""Rule-based diagnosis of structured network check results."""

from __future__ import annotations

import errno
from typing import Literal, TypedDict

from diagnostics import CheckResult


Confidence = Literal["low", "medium", "high"]
LikelyLayer = Literal["Layer 3", "Layer 4", "Layer 7", "unclear"]


class Evidence(TypedDict):
    """A concise reference to a specific diagnostic result."""

    check: str
    finding: str


class Diagnosis(TypedDict):
    suggested_diagnosis: str
    likely_layer: LikelyLayer
    confidence: Confidence
    supporting_evidence: list[Evidence]
    recommendations: list[str]


def _find_result(check_results: list[CheckResult], name: str) -> CheckResult | None:
    return next((result for result in check_results if result["name"] == name), None)


def _evidence(result: CheckResult, finding: str) -> Evidence:
    return {"check": result["name"], "finding": finding}


def _diagnosis(
    summary: str,
    layer: LikelyLayer,
    confidence: Confidence,
    evidence: list[Evidence],
    recommendations: list[str],
) -> Diagnosis:
    return {
        "suggested_diagnosis": summary,
        "likely_layer": layer,
        "confidence": confidence,
        "supporting_evidence": evidence,
        "recommendations": recommendations,
    }


def _tls_diagnosis(result: CheckResult) -> Diagnosis | None:
    details = result["details"]
    if details.get("expired"):
        return _diagnosis(
            "The TLS certificate has expired.",
            "Layer 7",
            "high",
            [_evidence(result, f"Certificate expiry: {details.get('expires_at', 'past due')}")],
            [
                "Ask the service owner to renew and deploy the certificate.",
                "Confirm the server clock and certificate deployment chain after renewal.",
            ],
        )
    if details.get("hostname_mismatch"):
        return _diagnosis(
            "The TLS certificate does not match the target hostname.",
            "Layer 7",
            "high",
            [_evidence(result, f"Certificate hostname does not match {details.get('hostname', 'the target')}")],
            [
                "Use the hostname covered by the certificate or ask the service owner to issue the correct certificate.",
                "Check DNS and the service's virtual-host configuration.",
            ],
        )
    if details.get("self_signed"):
        return _diagnosis(
            "The TLS endpoint presents a self-signed certificate that clients may not trust.",
            "Layer 7",
            "high",
            [_evidence(result, "Certificate subject and issuer are the same; the certificate is self-signed.")],
            [
                "For a production service, deploy a certificate from a trusted certificate authority.",
                "For an authorised internal test service, verify the certificate fingerprint through a trusted channel.",
            ],
        )
    if result["status"] == "fail":
        return _diagnosis(
            "The TLS handshake or certificate validation failed.",
            "Layer 7",
            "medium",
            [_evidence(result, result.get("raw_error") or "TLS validation did not pass.")],
            [
                "Review the TLS error and verify the server certificate chain and supported TLS configuration.",
                "Compare the result with a known-good client without bypassing certificate validation.",
            ],
        )
    return None


def _keyword_hints(description: str) -> list[str]:
    text = description.casefold()
    hints: list[str] = []
    if any(word in text for word in ("slow", "lag", "latency")):
        hints.append("The description mentions slowness or latency.")
    if any(word in text for word in ("certificate", "tls", "ssl", "https")):
        hints.append("The description mentions TLS or certificates.")
    if any(word in text for word in ("timeout", "timed out", "hang")):
        hints.append("The description mentions a timeout or stalled request.")
    if any(word in text for word in ("403", "401", "404", "forbidden", "unauthorised", "unauthorized")):
        hints.append("The description mentions an authentication or HTTP access problem.")
    if any(word in text for word in ("500", "502", "503", "504", "server error")):
        hints.append("The description mentions a server-side HTTP problem.")
    return hints


def _hint_only_diagnosis(description: str) -> Diagnosis:
    hints = _keyword_hints(description)
    if hints:
        return _diagnosis(
            "The checks did not identify a network failure; the problem description suggests an issue worth checking at the client or application.",
            "unclear",
            "low",
            [{"check": "Problem description", "finding": hint} for hint in hints],
            [
                "Reproduce the issue and note the exact time, URL, and client-side error.",
                "Compare with another browser, device, or network and inspect application logs if authorised.",
                "If the issue is intermittent, repeat checks during the affected period.",
            ],
        )
    return _diagnosis(
        "The available checks do not identify a specific network failure.",
        "unclear",
        "low",
        [],
        [
            "Confirm the issue can be reproduced and verify the target and port.",
            "Compare from another client or network and check application-specific logs.",
            "For intermittent issues, repeat the checks while the problem is occurring.",
        ],
    )


def analyse(check_results: list[CheckResult], description: str) -> Diagnosis:
    """Apply ordered rules; observed check results take priority over description keywords."""
    dns = _find_result(check_results, "DNS resolution")
    ping = _find_result(check_results, "Connectivity (ping)")
    tcp = _find_result(check_results, "TCP port")
    http = _find_result(check_results, "HTTP(S) response")
    tls = _find_result(check_results, "TLS certificate")

    if dns and dns["status"] == "fail":
        return _diagnosis(
            "DNS resolution failed for the target.",
            "Layer 7",
            "high",
            [_evidence(dns, dns.get("raw_error") or "No IP addresses were resolved.")],
            [
                "Check the hostname spelling and confirm it is expected to resolve.",
                "Verify the configured DNS resolver and relevant DNS record with the network or service owner.",
                "If authorised, compare resolution from another approved client or resolver.",
            ],
        )

    if tls:
        tls_issue = _tls_diagnosis(tls)
        if tls_issue:
            return tls_issue

    ping_unreachable = bool(
        ping
        and ping["details"].get("reachable") is False
        and (
            ping["details"].get("host_unreachable")
            or any(
                marker in (ping.get("raw_error") or "").casefold()
                for marker in ("host unreachable", "destination host unreachable", "network is unreachable")
            )
        )
    )
    tcp_unreachable = bool(
        tcp
        and (
            tcp["details"].get("error_code")
            in {
                errno.EHOSTUNREACH,
                errno.ENETUNREACH,
                10051,  # WSAENETUNREACH
                10065,  # WSAEHOSTUNREACH
            }
            or any(
                marker in (tcp.get("raw_error") or "").casefold()
                for marker in ("host unreachable", "network is unreachable", "no route to host")
            )
        )
    )
    if ping_unreachable or tcp_unreachable:
        evidence = []
        if ping_unreachable and ping:
            evidence.append(_evidence(ping, ping.get("raw_error") or "Host unreachable."))
        if tcp_unreachable and tcp:
            evidence.append(_evidence(tcp, tcp.get("raw_error") or "No route to host."))
        return _diagnosis(
            "The target appears unreachable from this machine or network.",
            "Layer 3",
            "high",
            evidence,
            [
                "Confirm the target address and that the host is powered on and connected.",
                "Check the local network path, gateway, and routing with the network administrator.",
                "Treat an ICMP-only failure as inconclusive because ICMP may be blocked.",
            ],
        )

    if tcp and tcp["details"].get("state") == "closed":
        return _diagnosis(
            "The TCP connection was refused; the selected port appears closed.",
            "Layer 4",
            "high",
            [_evidence(tcp, f"Connection refused on port {tcp['details'].get('port', 'unknown')}.")],
            [
                "Confirm the service is expected to listen on this port.",
                "Ask the service owner to check whether the service is running and bound to the expected interface.",
                "Verify the configured port with the service documentation or administrator.",
            ],
        )

    if tcp and tcp["details"].get("state") == "filtered_or_timeout":
        return _diagnosis(
            "The TCP connection timed out; traffic may be filtered or the target may not be responding.",
            "Layer 4",
            "medium",
            [_evidence(tcp, tcp.get("raw_error") or "TCP connect timed out.")],
            [
                "Check approved firewall or network access policies for this host and port.",
                "Ask the service or network owner to confirm the service is listening and reachable from this client.",
                "Repeat the test from an authorised comparison point; a timeout alone does not prove a firewall block.",
            ],
        )

    if http and http["details"].get("redirect_loop"):
        return _diagnosis(
            "The HTTP(S) endpoint exceeded the redirect limit, indicating a redirect loop or excessive redirect chain.",
            "Layer 7",
            "high",
            [_evidence(http, http.get("raw_error") or "Too many redirects.")],
            [
                "Review the redirect chain and the site's canonical URL, proxy, and HTTP-to-HTTPS rules.",
                "Ask the application or web-server owner to correct any redirect cycle.",
            ],
        )

    status_code = http["details"].get("status_code") if http else None
    if isinstance(status_code, int) and 400 <= status_code < 500:
        messages = {
            401: "The HTTP endpoint requires authentication (401 Unauthorized).",
            403: "The HTTP endpoint denied access (403 Forbidden).",
            404: "The requested resource was not found (404 Not Found).",
        }
        summary = messages.get(status_code, f"The HTTP endpoint returned client error {status_code}.")
        recommendation = (
            "Ask the application owner to verify the resource path and routing."
            if status_code == 404
            else "Check access policy and authentication with the service owner; do not enter credentials into this tool."
        )
        return _diagnosis(
            summary,
            "Layer 7",
            "high",
            [_evidence(http, f"HTTP status code {status_code}.")],
            [
                recommendation,
                "Confirm the requested application path and expected access from an authorised account or client.",
            ],
        )

    if isinstance(status_code, int) and 500 <= status_code < 600:
        return _diagnosis(
            f"The HTTP endpoint returned server error {status_code}.",
            "Layer 7",
            "high",
            [_evidence(http, f"HTTP status code {status_code}.")],
            [
                "Ask the application or service owner to inspect server-side logs and service health.",
                "For 502 or 504, also verify the upstream service and proxy/gateway path; for 503, check capacity or maintenance state.",
                "Retry later only if appropriate and record the time and returned status for the service owner.",
            ],
        )

    http_timed_out = bool(
        http
        and http["status"] == "fail"
        and http["details"].get("timed_out")
        and tcp
        and tcp["details"].get("state") == "open"
    )
    if http_timed_out:
        return _diagnosis(
            "TCP connectivity succeeded, but the HTTP(S) request timed out; investigate the application or its upstream dependencies.",
            "Layer 7",
            "high",
            [
                _evidence(tcp, "TCP connection succeeded."),
                _evidence(http, http.get("raw_error") or "HTTP response timed out."),
            ],
            [
                "Check application health and server-side logs with the service owner.",
                "Review upstream dependencies, proxy behaviour, and request processing time.",
                "Repeat with a short, approved request and compare the endpoint from another authorised client.",
            ],
        )

    if http and http["status"] == "fail" and not http["details"].get("tls_error"):
        return _diagnosis(
            "The HTTP(S) request failed after the transport check; the application endpoint may be unavailable.",
            "Layer 7",
            "medium",
            [_evidence(http, http.get("raw_error") or "HTTP request did not complete successfully.")],
            [
                "Check the endpoint and application health with the service owner.",
                "Review proxy, upstream, and server logs using the reported time.",
            ],
        )

    response_time = http["details"].get("response_time_ms") if http else None
    if isinstance(response_time, (int, float)) and response_time >= 2000:
        return _diagnosis(
            f"The HTTP response was slow ({response_time:g} ms).",
            "Layer 7",
            "medium",
            [_evidence(http, f"HTTP response time was {response_time:g} ms (slow threshold: 2000 ms).")],
            [
                "Repeat the measurement to determine whether the delay is consistent or intermittent.",
                "Compare network latency and application response time from an authorised client.",
                "Ask the service owner to review server load and upstream dependencies.",
            ],
        )

    if tcp and tcp["details"].get("state") == "open" and not http:
        return _diagnosis(
            "The TCP port is open, but no HTTP(S) check result is available to verify the application protocol.",
            "Layer 7",
            "low",
            [_evidence(tcp, "TCP connection succeeded.")],
            [
                "Confirm the port is intended to serve HTTP or HTTPS and select the correct scheme.",
                "Ask the service owner which application protocol is expected on this port.",
            ],
        )

    # A ping warning alone is deliberately not treated as a host outage.
    return _hint_only_diagnosis(description)
