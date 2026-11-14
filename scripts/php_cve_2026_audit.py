#!/usr/bin/env python3
"""Non-exploit, IP-based PHP CVE-2026-109618 / CVE-2026-109619 triage.

Python 3.10+, standard library only. A banner is evidence, never proof of absence.
See php_cve_2026_audit_README.md for coverage limits and remediation verification.
"""

from __future__ import annotations

import argparse
import csv
import http.client
import io
import ipaddress
import itertools
import json
import math
import re
import socket
import ssl
import sys
import threading
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


CVES = ("CVE-2026-109618", "CVE-2026-109619")
FIXED = {(8, 2): 35, (8, 3): 36, (8, 4): 27, (8, 5): 12}
SOURCES = [
    "https://www.php.net/archive/2026.php#2026-10-21-5",
    "https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w",
    "https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp",
]
DEFAULT_PORTS = "80,443,8000,8080,8443,8888"
PHP_TOKEN = re.compile(r"\bPHP/([^\s,;()]+)", re.IGNORECASE)
MAX_HEADER_BYTES = 65536


def version_status(version: str) -> str:
    """Compare only stable, explicitly covered branches; never infer future fixes."""
    if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,5}", version):
        return "UNKNOWN_VERSION_RANGE"
    major, minor, patch = map(int, version.split("."))
    branch = (major, minor)
    if branch in FIXED:
        return "REPORTED_FIXED_VERSION" if patch >= FIXED[branch] else "SUSPECTED_AFFECTED"
    if (major == 5 and minor <= 6) or (major == 7 and minor <= 4) or branch in ((8, 0), (8, 1)):
        return "SUSPECTED_AFFECTED"
    return "UNKNOWN_VERSION_RANGE"


def analyze_headers(headers: list[tuple[str, str]]) -> dict:
    versions: set[str] = set()
    evidence: list[str] = []
    unversioned_banner = False
    for name, value in headers:
        lower = name.lower()
        if lower in ("server", "x-powered-by") and re.search(r"\bPHP\b", value, re.I):
            evidence.append(f"{name}: {value}")
            tokens = PHP_TOKEN.findall(value)
            versions.update(tokens)
            if not tokens:
                unversioned_banner = True
        elif lower == "set-cookie" and re.match(r"\s*PHPSESSID\s*=", value, re.I):
            evidence.append("Set-Cookie: PHPSESSID=<redacted> (weak indicator)")
    partial_versions = {v for v in versions if re.fullmatch(r"\d+(?:\.\d+)?", v)}
    unversioned_banner = unversioned_banner or bool(partial_versions)
    states = {version_status(version) for version in versions - partial_versions}
    if "SUSPECTED_AFFECTED" in states:
        status = "SUSPECTED_AFFECTED"
        reason = "Reported PHP version precedes its upstream fix or is a legacy branch; verify vendor backports."
    elif "UNKNOWN_VERSION_RANGE" in states:
        status = "UNKNOWN_VERSION_RANGE"
        reason = "Version is custom, incomplete, prerelease or outside the verified branch table; verify the build."
    elif unversioned_banner:
        status = "UNKNOWN_PHP_VERSION"
        reason = "At least one PHP banner omits its version; evidence does not establish all runtimes."
    elif states:
        status = "REPORTED_FIXED_VERSION"
        reason = "Observed banner reaches the upstream fix; verify actual serving runtimes and every backend."
    elif evidence:
        status = "UNKNOWN_PHP_VERSION"
        reason = "PHP indicator found without a usable version; the cookie name alone is not proof of PHP."
    else:
        status = "UNKNOWN_NO_PHP_EVIDENCE"
        reason = "No PHP header evidence; hidden PHP, other routes and virtual hosts remain unassessed."
    return {
        "assessment": status,
        "php_versions": sorted(versions),
        "php_evidence": evidence,
        "reason": reason,
    }


def load_targets(path: Path, max_hosts: int) -> list[str]:
    targets: dict[str, None] = {}
    with path.open(encoding="utf-8-sig") as handle:
        for line_no, line in enumerate(handle, 1):
            value = line.split("#", 1)[0].strip()
            if not value:
                continue
            try:
                if "%" in value:
                    raise ValueError("IPv6 zone IDs are not supported")
                if "/" in value:
                    network = ipaddress.ip_network(value, strict=True)
                    excluded = 2 if network.version == 4 and network.prefixlen < 31 else 0
                    if network.version == 6 and network.prefixlen < 127:
                        excluded = 1
                    if network.num_addresses - excluded > max_hosts:
                        raise ValueError(f"CIDR exceeds --max-hosts={max_hosts}")
                    addresses = network.hosts()
                else:
                    addresses = [ipaddress.ip_address(value)]
                for address in addresses:
                    if address.is_multicast or address.is_unspecified:
                        raise ValueError("unspecified and multicast targets are not supported")
                    targets[str(address)] = None
                    if len(targets) > max_hosts:
                        raise ValueError(f"target list exceeds --max-hosts={max_hosts}")
            except ValueError as exc:
                raise ValueError(f"{path}:{line_no}: {exc}") from exc
    if not targets:
        raise ValueError("target file contains no IP addresses")
    return list(targets)


def parse_ports(value: str) -> list[int]:
    ports: set[int] = set()
    for item in value.split(","):
        item = item.strip()
        if not re.fullmatch(r"\d+(?:-\d+)?", item):
            raise ValueError(f"invalid port or range: {item!r}")
        ends = [int(part) for part in item.split("-")]
        first, last = ends[0], ends[-1]
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"port range must be within 1..65535: {item}")
        ports.update(range(first, last + 1))
    return sorted(ports)


def load_vhosts(path: Path | None, targets: list[str]) -> dict[str, list[str]]:
    mappings: dict[str, list[str]] = {}
    if path is None:
        return mappings
    allowed = set(targets)
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != ["ip", "hostname"]:
            raise ValueError("vhost CSV header must be exactly: ip,hostname")
        for line_no, row in enumerate(reader, 2):
            try:
                if None in row or not row.get("ip") or not row.get("hostname"):
                    raise ValueError("expected two nonempty columns")
                ip = str(ipaddress.ip_address(row["ip"].strip()))
                if ip not in allowed:
                    raise ValueError(f"IP {ip} is outside the target list")
                raw = row["hostname"]
                if any(ord(c) < 32 or ord(c) == 127 for c in raw):
                    raise ValueError("hostname contains control characters")
                hostname = raw.strip().rstrip(".").encode("idna").decode("ascii").lower()
                label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                if len(hostname) > 253 or not re.fullmatch(fr"{label}(?:\.{label})*", hostname):
                    raise ValueError("hostname must be a DNS name without URL, port or wildcard")
                try:
                    ipaddress.ip_address(hostname)
                except ValueError:
                    pass
                else:
                    raise ValueError("hostname must be a DNS name, not another IP")
                names = mappings.setdefault(ip, [])
                if hostname not in names:
                    names.append(hostname)
            except (ValueError, UnicodeError) as exc:
                raise ValueError(f"{path}:{line_no}: {exc}") from exc
    return mappings


class ScanStopped(Exception):
    pass


class RateLimiter:
    """Global connection start rate, including TCP discovery and HTTP probes."""

    def __init__(self, rate: float, stop: threading.Event):
        self.interval = 1.0 / rate
        self.stop = stop
        self.lock = threading.Lock()
        self.next_start = 0.0

    def acquire(self) -> None:
        with self.lock:
            delay = max(0.0, self.next_start - time.monotonic())
            if self.stop.wait(delay):
                raise ScanStopped()
            self.next_start = time.monotonic() + self.interval


def connect_ip(ip: str, port: int, timeout: float) -> socket.socket:
    # Numeric address only: never resolve a discovered hostname or use an HTTP proxy.
    sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((ip, port))
        return sock
    except BaseException:
        sock.close()
        raise


def receive_headers(sock: socket.socket, deadline: float) -> tuple[int, list[tuple[str, str]]]:
    data = b""
    received = 0
    for _ in range(5):  # Bounded handling of 1xx responses such as Early Hints.
        while b"\r\n\r\n" not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP header deadline exceeded")
            sock.settimeout(remaining)
            chunk = sock.recv(min(4096, MAX_HEADER_BYTES - received + 1))
            if not chunk:
                raise ValueError("connection closed before complete HTTP headers")
            received += len(chunk)
            data += chunk
            if received > MAX_HEADER_BYTES:
                raise ValueError("HTTP headers exceed 64 KiB read limit")
        block, data = data.split(b"\r\n\r\n", 1)
        first, _, rest = block.partition(b"\r\n")
        match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?:[ \t].*)?", first)
        if not match or not 100 <= int(match[1]) <= 599:
            raise ValueError("response is not HTTP/1.x")
        status = int(match[1])
        if 100 <= status < 200 and status != 101:
            continue
        headers = http.client.parse_headers(io.BytesIO(rest + b"\r\n\r\n"))
        return status, list(headers.items())
    raise ValueError("too many informational HTTP responses")


def authority(host: str, port: int, scheme: str) -> str:
    hostpart = f"[{host}]" if ":" in host else host
    return hostpart if port == (443 if scheme == "https" else 80) else f"{hostpart}:{port}"


def base_row(ip: str, port: int, host: str = "", scheme: str = "", path: str = "") -> dict:
    return {
        "ip": ip, "port": port, "hostname": host, "scheme": scheme, "path": path,
        "url": f"{scheme}://{authority(host, port, scheme)}{path}" if scheme else "",
        "tcp_state": "open", "http_status": None, "tls_verified": None,
        "assessment": "UNKNOWN_PROTOCOL", "php_versions": [], "php_evidence": [],
        "server": "", "redirect_location": "", "redirect_hostname": "",
        "reason": "HTTP service could not be assessed.", "error": "",
    }


def probe_http(ip: str, port: int, host: str, scheme: str, path: str,
               args: argparse.Namespace, limiter: RateLimiter, tls_context: ssl.SSLContext) -> dict:
    row = base_row(ip, port, host, scheme, path)
    sock = None
    try:
        limiter.acquire()
        deadline = time.monotonic() + args.timeout
        sock = connect_ip(ip, port, args.timeout)
        if scheme == "https":
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            sock = tls_context.wrap_socket(sock, server_hostname=host)
            row["tls_verified"] = not args.insecure
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("probe deadline exceeded")
        sock.settimeout(remaining)
        request = (
            f"{args.method} {path} HTTP/1.1\r\n"
            f"Host: {authority(host, port, scheme)}\r\n"
            "User-Agent: PHP-CVE-Inventory/1.0\r\n"
            "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))
        status, headers = receive_headers(sock, deadline)
        row["http_status"] = status
        row.update(analyze_headers(headers))
        row["server"] = "; ".join(v for k, v in headers if k.lower() == "server")
        locations = [v for k, v in headers if k.lower() == "location"]
        if locations:
            row["redirect_location"] = locations[0]
            try:
                row["redirect_hostname"] = urlsplit(locations[0]).hostname or ""
            except ValueError:
                pass
    except (OSError, ValueError, http.client.HTTPException) as exc:
        # Do not persist arbitrary error strings which may include remote response data.
        row["error"] = type(exc).__name__
        if isinstance(exc, ssl.SSLCertVerificationError):
            row["reason"] = "TLS certificate validation failed; service remains unassessed."
        else:
            row["reason"] = "No usable HTTP headers; check protocol, path, Host/SNI, filtering and connectivity."
    finally:
        if sock is not None:
            sock.close()
    return row


def scan_port(ip: str, port: int, args: argparse.Namespace, mappings: dict,
              limiter: RateLimiter, tls_context: ssl.SSLContext) -> list[dict]:
    limiter.acquire()
    try:
        with connect_ip(ip, port, args.timeout):
            pass
    except OSError as exc:
        row = base_row(ip, port)
        row.update(
            tcp_state="refused" if isinstance(exc, ConnectionRefusedError) else "unreachable_or_filtered",
            assessment="UNKNOWN_TCP", error=type(exc).__name__,
            reason="TCP connection failed from this scanner; this is not evidence of absence.",
        )
        return [row]
    schemes = ("https", "http") if port in (443, 8443, 9443) else ("http", "https")
    rows = []
    for host, scheme, path in itertools.product([ip] + mappings.get(ip, []), schemes, args.path):
        rows.append(probe_http(ip, port, host, scheme, path, args, limiter, tls_context))
    return rows


def csv_value(value):
    if isinstance(value, (list, dict)):
        value = json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@"))
                                   or value.startswith(("\t", "\r", "\n"))):
        return "'" + value  # Prevent formula execution when remote headers are opened in Excel.
    return value


def write_reports(prefix: Path, report: dict) -> tuple[Path, Path]:
    json_path = Path(str(prefix) + ".json")
    csv_path = Path(str(prefix) + ".csv")
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    columns = list(base_row("", 0)) + list(CVES)
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in report["results"]:
            writer.writerow({k: csv_value(row.get(k, "")) for k in columns})
    return json_path, csv_path


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", required=True, type=Path, help="UTF-8 file: one IP/CIDR per line")
    parser.add_argument("--ports", default=DEFAULT_PORTS, help="comma-separated ports/ranges, e.g. 80,443,8000-8100")
    parser.add_argument("--output", type=Path, default=Path("php_audit"), help="report prefix, writes .json and .csv")
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--rate", type=float, default=10, help="global connection starts per second")
    parser.add_argument("--timeout", type=float, default=3, help="seconds per TCP discovery or complete HTTP probe")
    parser.add_argument("--max-hosts", type=int, default=4096)
    parser.add_argument("--max-probes", type=int, default=1000000, help="maximum IP-port discovery tasks")
    parser.add_argument("--max-http-probes", type=int, default=1000000,
                        help="maximum possible HTTP/HTTPS requests including all hosts and paths")
    parser.add_argument("--path", action="append", help="known safe, ASCII/percent-encoded request path; repeatable")
    parser.add_argument("--method", choices=("HEAD", "GET"), default="HEAD", help="GET also stores headers only")
    parser.add_argument("--vhosts", type=Path, help="optional CSV with exact header: ip,hostname")
    parser.add_argument("--insecure", action="store_true", help="disable TLS certificate verification; recorded in report")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    try:
        if not 1 <= args.workers <= 128:
            raise ValueError("--workers must be 1..128")
        if not math.isfinite(args.rate) or not 0.1 <= args.rate <= 1000:
            raise ValueError("--rate must be 0.1..1000")
        if not math.isfinite(args.timeout) or not 0.1 <= args.timeout <= 60:
            raise ValueError("--timeout must be 0.1..60")
        if args.max_hosts < 1 or args.max_probes < 1 or args.max_http_probes < 1:
            raise ValueError("--max-hosts, --max-probes and --max-http-probes must be positive")
        args.path = list(dict.fromkeys(args.path or ["/"]))
        for path in args.path:
            if (not path.startswith("/") or path.startswith("//") or "#" in path
                    or len(path) > 2048 or any(ord(c) <= 32 or ord(c) >= 127 for c in path)):
                raise ValueError("--path must be an ASCII/percent-encoded absolute path without fragment or whitespace")
        targets = load_targets(args.targets, args.max_hosts)
        ports = parse_ports(args.ports)
        mappings = load_vhosts(args.vhosts, targets)
        planned = len(targets) * len(ports)
        if planned > args.max_probes:
            raise ValueError(f"{planned} IP-port tasks exceed --max-probes={args.max_probes}")
        http_upper_bound = 2 * len(args.path) * len(ports) * sum(1 + len(mappings.get(ip, [])) for ip in targets)
        if http_upper_bound > args.max_http_probes:
            raise ValueError(f"up to {http_upper_bound} HTTP probes exceed --max-http-probes={args.max_http_probes}")
        outputs = [Path(str(args.output) + ext).resolve() for ext in (".json", ".csv")]
        inputs = {p.resolve() for p in (args.targets, args.vhosts) if p is not None}
        if any(output in inputs for output in outputs):
            raise ValueError("output paths must not overwrite input files")
        if any(output.exists() for output in outputs):
            raise ValueError("output already exists; select a new --output prefix")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    if args.insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    stop = threading.Event()
    limiter = RateLimiter(args.rate, stop)
    jobs = iter(itertools.product(targets, ports))
    results: list[dict] = []
    completed_by_ip: Counter = Counter()
    completed = 0
    internal_errors = []
    interrupted = False
    started = datetime.now(timezone.utc).isoformat()
    last_progress = time.monotonic()
    pending = {}
    pool = ThreadPoolExecutor(max_workers=args.workers)
    print(f"Scanning {len(targets)} IPs x {len(ports)} ports; up to {http_upper_bound} HTTP probes; "
          f"{args.rate:g} connections/sec. "
          "Results are triage only, never proof of absence.", file=sys.stderr)
    try:
        while True:
            while len(pending) < args.workers * 2:
                job = next(jobs, None)
                if job is None:
                    break
                pending[pool.submit(scan_port, *job, args, mappings, limiter, context)] = job
            if not pending:
                break
            done, _ = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
            for future in done:
                ip, port = pending.pop(future)
                try:
                    results.extend(future.result())
                except Exception as exc:
                    internal_errors.append({"ip": ip, "port": port, "error": type(exc).__name__})
                    row = base_row(ip, port)
                    row.update(tcp_state="unknown", assessment="UNKNOWN_PROTOCOL",
                               error=type(exc).__name__, reason="Internal scanner error; task could not be assessed.")
                    results.append(row)
                completed += 1
                completed_by_ip[ip] += 1
            if time.monotonic() - last_progress >= 10:
                print(f"Completed IP-port tasks: {completed}/{planned}", file=sys.stderr)
                last_progress = time.monotonic()
    except KeyboardInterrupt:
        interrupted = True
        print("Interrupted; writing completed task evidence as an incomplete report.", file=sys.stderr)
    finally:
        stop.set()
        for future in pending:
            future.cancel()
        pool.shutdown(wait=True, cancel_futures=True)
    target_order = {ip: index for index, ip in enumerate(targets)}
    results.sort(key=lambda r: (target_order[r["ip"]], r["port"], r["hostname"], r["scheme"], r["path"]))
    counts: Counter = Counter()
    assets = {ip: {"ip": ip, "completed_port_tasks": completed_by_ip[ip], "planned_port_tasks": len(ports),
                   "assessment_counts": {}, "absence_confirmed": False} for ip in targets}
    for row in results:
        counts[row["assessment"]] += 1
        per_ip = assets[row["ip"]]["assessment_counts"]
        per_ip[row["assessment"]] = per_ip.get(row["assessment"], 0) + 1
        for cve in CVES:
            row[cve] = row["assessment"]
    report = {
        "schema_version": 1, "rules_verified_on": "2026-10-24", "cves": CVES, "sources": SOURCES,
        "fixed_upstream_versions": [f"{a}.{b}.{v}" for (a, b), v in FIXED.items()],
        "started_at_utc": started, "finished_at_utc": datetime.now(timezone.utc).isoformat(),
        "scan_complete": completed == planned and not interrupted and not internal_errors,
        "interrupted": interrupted, "internal_errors": internal_errors,
        "completed_port_tasks": completed, "planned_port_tasks": planned, "absence_confirmed": False,
        "http_probe_upper_bound": http_upper_bound,
        "scope": {"targets": targets, "ports": ports, "paths": args.path, "vhosts": mappings,
                  "method": args.method, "workers": args.workers, "connection_rate": args.rate,
                  "timeout_seconds": args.timeout, "tls_verification": not args.insecure,
                  "redirects_followed": False},
        "limitations": [
            "HTTP headers are untrusted hints; upstream version checks do not verify vendor backports.",
            "No finding certifies absence: hidden PHP, unlisted ports, vhosts, paths and backends remain unknown.",
            "Default IP virtual host and explicitly supplied Host/SNI names only; no DNS discovery.",
            "Ordinary HEAD/GET only; no exploit, OOM, upload or command execution tests.",
            "Verify packages/builds of actual web runtimes and restart all workers to close the audit.",
        ],
        "assessment_counts": dict(counts), "assets": list(assets.values()), "results": results,
    }
    try:
        json_path, csv_path = write_reports(args.output, report)
    except OSError as exc:
        print(f"Failed to write reports: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"scan_complete": report["scan_complete"], "absence_confirmed": False,
                      "assessment_counts": dict(counts), "json": str(json_path), "csv": str(csv_path)},
                     ensure_ascii=False, indent=2))
    return 130 if interrupted else (2 if internal_errors else 0)


if __name__ == "__main__":
    sys.exit(main())
