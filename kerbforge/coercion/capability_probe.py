"""Non-invasive TCP reachability checks; no RPC bind or authentication trigger."""
from __future__ import annotations

import socket
from dataclasses import asdict, dataclass
from datetime import datetime, timezone


@dataclass(frozen=True, slots=True)
class PortProbeResult:
    host: str
    port: int
    reachable: bool
    elapsed_ms: float
    checked_at: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


def probe_tcp(host: str, port: int, timeout: float = 2.0) -> PortProbeResult:
    """Check whether a TCP connection can be established to host:port.

    This only completes a TCP handshake. It does not send application data,
    authenticate, enumerate RPC interfaces, or invoke a remote procedure.
    """
    if not host or not 1 <= int(port) <= 65535:
        raise ValueError("host and a TCP port in range 1..65535 are required")
    if not 0.1 <= float(timeout) <= 30.0:
        raise ValueError("timeout must be between 0.1 and 30 seconds")

    started = datetime.now(timezone.utc)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, int(port)))
        elapsed = (datetime.now(timezone.utc) - started).total_seconds() * 1000
        reachable = result == 0
        detail = "TCP connection established" if reachable else f"connect_ex returned {result}"
    except OSError as exc:
        elapsed = (datetime.now(timezone.utc) - started).total_seconds() * 1000
        reachable = False
        detail = f"{type(exc).__name__}: {exc}"
    finally:
        sock.close()

    return PortProbeResult(
        host=host, port=int(port), reachable=reachable,
        elapsed_ms=round(elapsed, 2), checked_at=started.isoformat(), detail=detail,
    )


def probe_common_ad_ports(host: str, timeout: float = 2.0) -> list[dict]:
    """Check common AD service ports. Results indicate reachability only."""
    ports = (53, 88, 135, 389, 445, 464, 636, 3268, 3269, 9389)
    return [probe_tcp(host, port, timeout).to_dict() for port in ports]
