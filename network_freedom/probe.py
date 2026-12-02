"""DNS, TCP and verified TLS diagnostics for a user-selected host."""
from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from dataclasses import asdict, dataclass
from typing import Callable


@dataclass(frozen=True)
class Result:
    stage: str
    ok: bool
    elapsed_ms: float
    detail: str


def validate_host(host: str) -> str:
    host = host.strip().rstrip(".")
    if not host or len(host) > 253 or any(c.isspace() for c in host):
        raise ValueError("Enter a single hostname or IP address")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    host = host.encode("idna").decode("ascii").lower()
    labels = host.split(".")
    if any(not label or len(label) > 63 or label.startswith("-")
           or label.endswith("-") or not all(c.isalnum() or c == "-" for c in label)
           for label in labels):
        raise ValueError("Invalid hostname; omit URL scheme, path and port")
    return host


def measure(stage: str, operation: Callable[[], str]) -> Result:
    start = time.monotonic()
    try:
        detail = operation()
        ok = True
    except (OSError, ValueError) as exc:
        detail = f"{type(exc).__name__}: {exc}"
        ok = False
    return Result(stage, ok, round((time.monotonic() - start) * 1000, 2), detail)


def diagnose(host: str, port: int = 443, timeout: float = 5.0,
             tls: bool = True) -> list[dict]:
    host = validate_host(host)
    if not 1 <= port <= 65535 or not 0.1 <= timeout <= 30:
        raise ValueError("Port must be 1–65535 and timeout 0.1–30 seconds")
    addresses: list[str] = []

    def dns() -> str:
        # System resolver timeouts are OS-controlled, not the socket timeout.
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses.extend(dict.fromkeys(record[4][0] for record in records))
        if not addresses:
            raise OSError("No addresses returned")
        return ", ".join(addresses)

    def tcp() -> str:
        with socket.create_connection((host, port), timeout=timeout) as conn:
            return f"Connected to {conn.getpeername()[0]}:{port}"

    def handshake() -> str:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as conn:
            with context.wrap_socket(conn, server_hostname=host) as session:
                return f"{session.version()} / {session.cipher()[0]} (certificate verified)"

    results = [measure("dns", dns)]
    if results[0].ok:
        results.append(measure("tcp", tcp))
        if tls and results[-1].ok:
            results.append(measure("tls", handshake))
    return [asdict(result) for result in results]
