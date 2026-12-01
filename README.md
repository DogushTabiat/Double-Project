# Local Network Troubleshooter

A local, read-only troubleshooting assistant for IT Support Officers investigating Layer 3, Layer 4, and Layer 7 connectivity problems. It checks one permitted hostname/IP and one port per request, then provides a rule-based diagnosis, supporting evidence, and practical next steps.

> **Assistive only:** Results are not guaranteed technical advice. Confirm findings with the relevant network or application owner before taking action. This tool never changes firewall rules, network configuration, or system settings.

## Features

- DNS resolution with addresses and elapsed time.
- One cross-platform ping attempt. A failed ping is advisory because ICMP is commonly blocked.
- One TCP connection attempt with separate outcomes for open, refused/closed, timeout/filtering, and other errors.
- HTTP(S) status, response time, redirect chain, selected headers, and bounded response-body size.
- TLS certificate validity, expiry, hostname match, self-signed/untrusted issuer indicators, and negotiated protocol.
- Ordered, explicit analysis rules behind the `analyse(check_results, description)` interface.
- Local Flask form with input validation, required permission confirmation, default private/loopback allowlist, and per-client rate limiting.
- Minimal optional local logging. The free-text description is not logged or persisted.
- Loopback-only test services and a pytest scenario matrix that exports a CSV.

## Requirements

- Python 3.10 or later.
- OpenSSL is optional for the application; it is used to generate local test certificates for the HTTPS scenarios.

Python dependencies are listed in `requirements.txt`: Flask, requests, and pytest. The diagnostics and test-service code otherwise use the Python standard library.

## Installation

From the folder containing this README:

### Windows PowerShell

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell prevents virtual-environment activation, use the venv interpreter directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Run the web app

```text
python app.py
```

Open <http://127.0.0.1:5000>. The development server binds only to loopback and runs with debug mode disabled. Do not expose this prototype to an untrusted network.

Enter a hostname/IP, port, optional problem description, and HTTP/HTTPS selection. The Auto option uses HTTPS on port 443 and HTTP otherwise. Confirm that you have permission to test the target before submitting.

### Target allowlist and request controls

`config.py` contains the default allowlist:

- `localhost` and loopback addresses.
- The private IPv4 networks `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`.
- Optional explicitly permitted hostnames in `EXTRA_PERMITTED_HOSTS`.

For example, to add an organisation-approved hostname, set:

```python
EXTRA_PERMITTED_HOSTS = {"approved-host.example.internal"}
```

Only add targets for which you have explicit authorisation. Hostnames not explicitly listed must resolve exclusively to allowed private/loopback addresses. The app allows at most `MAX_REQUESTS_PER_MINUTE` diagnostic submissions per client; check timeouts and the maximum description length are also configurable in `config.py`.

Local logging can be disabled with `LOGGING_ENABLED = False`. When enabled, the rotating log in `instance/diagnostics.log` records only a timestamp, target, port, and diagnosis. The description is neither logged nor written to disk. Do not enter credentials, passwords, or personal data.

### Privacy

Checks run from the machine hosting the app. Avoid submitting personal or confidential details. The application minimises stored data and provides a local-only log, but operators remain responsible for their organisation’s privacy and GDPR requirements, retention policy, and authorisation process.

## Local test services

The recommended manager starts all available scenarios on `127.0.0.1`. Port `9002` is intentionally left without a listener to represent a closed port. Port `9009` is a loopback-only manager control endpoint; use the manager rather than calling it directly.

```text
python -m test_services.manage_services start
python -m test_services.manage_services status
python -m test_services.manage_services stop
```

The start command generates test-only certificates with OpenSSL if available. Without OpenSSL, the HTTP/TCP scenarios still start, but the HTTPS scenarios are unavailable. Generated certificates, keys, and manager state are local ignored files.

| Port | Scenario | How to exercise it |
|---:|---|---|
| 9001 | Healthy HTTP | Returns `200 OK`. |
| 9002 | Closed TCP port | No service is started on this port. |
| 9003 | TCP accepts but sends no HTTP response | The HTTP request should time out. |
| 9004 | Slow HTTP | Waits 5 seconds by default, then returns `200 OK`. |
| 9005 | HTTP status codes | `/403`, `/404`, `/500`, and `/503` return their named status; other paths return `200`. |
| 9006 | Redirect loop | Redirects repeatedly between two local paths. |
| 9007 | Self-signed HTTPS | Uses a generated self-signed certificate. |
| 9008 | Mismatched HTTPS | Uses a self-signed certificate for `wrong.local`, not `localhost`. |
| 9009 | Local manager control | Used only by the start/stop script. |

Each listener binds to loopback only. To run one standalone service, use `python -m test_services.servers healthy`, replacing `healthy` with `silent`, `slow`, `status`, `redirect`, `https-self-signed`, or `https-mismatch`. Stop a standalone service with Ctrl+C. The closed-port command simply confirms that port 9002 remains unbound. The slow service delay can be adjusted with `--delay`, for example `python -m test_services.servers slow --delay 2`.

To generate certificates manually:

```text
python -m test_services.certificates
```

OpenSSL is required for certificate generation. The generated certificates and private keys are solely for local evaluation and must not be used by production services.

## Run tests and export evaluation results

Run the unit tests and live scenario matrix from the project folder:

```text
python -m pytest -q -s
```

The scenario runner starts and stops the local services, prints a table containing the scenario, expected diagnosis, actual diagnosis, and pass/fail, and writes the full results to:

```text
tests/scenario_results.csv
```

The CSV is overwritten on each test run. TLS rows are skipped if OpenSSL is unavailable. The live slow-response scenario waits about five seconds; the complete suite takes longer than a unit-only run.

To run only rule tests or the live scenario runner:

```text
python -m pytest -q tests/test_analysis.py
python -m pytest -q -s tests/test_scenarios.py
```

## Analysis rules and extension point

`analysis.py` evaluates observable results in priority order: DNS failure, TLS certificate issues, explicit host-unreachable evidence, TCP refusal/timeout, redirect loops, HTTP client/server errors, HTTP timeouts, then slow responses. If checks show no failure, description keywords can add a low-confidence hint, but they do not override check results.

The public interface is:

```python
analyse(check_results, description) -> Diagnosis
```

The result contains `suggested_diagnosis`, `likely_layer`, `confidence`, `supporting_evidence`, and ordered `recommendations`. A future analysis engine can implement this interface while leaving diagnostics and the web presentation unchanged.

## Limitations

- Ping failure alone cannot establish that a host is unreachable; ICMP may be blocked.
- DNS lookup uses the operating system resolver, which does not expose a cancellable timeout through Python’s standard socket API.
- Network calls use short socket/request timeouts; real service behaviour, proxies, and intermittent conditions can differ.
- The web form requests the root path. The local scenario runner calls explicit paths for status-code tests.
- TLS diagnosis depends on certificate information provided by the local Python/OpenSSL runtime and the server.
- Default target policy is deliberately restrictive. A configured extra hostname is an explicit exception and should be added only with authorisation.
- This academic prototype is not a monitoring platform, vulnerability scanner, or replacement for approved operational tooling.

## Possible future improvements

- Add an organisation-controlled authentication mechanism if the app is ever shared beyond one local user.
- Add configurable check thresholds and a safe way to compare repeated measurements.
- Support structured exports or additional rule packs for specific internal services.
- Validate the prototype against a broader set of operating systems, DNS behaviours, proxies, and TLS implementations.
