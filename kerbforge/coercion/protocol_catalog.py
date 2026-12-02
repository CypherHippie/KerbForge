"""Reference catalogue for reviewing AD authentication-trigger surfaces.

This module is descriptive only. It never invokes RPC methods or requests
remote authentication.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True, slots=True)
class ProtocolProfile:
    name: str
    transport: str
    default_ports: tuple[int, ...]
    purpose: str
    telemetry: tuple[str, ...]
    review_notes: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["default_ports"] = list(self.default_ports)
        data["telemetry"] = list(self.telemetry)
        return data


PROTOCOLS: tuple[ProtocolProfile, ...] = (
    ProtocolProfile(
        name="MS-RPRN / Print Spooler", transport="RPC over SMB or TCP",
        default_ports=(135, 445),
        purpose="Remote printing and spooler management interfaces.",
        telemetry=("PrintService operational logs", "RPC client/server telemetry", "SMB authentication logs"),
        review_notes="Review whether the Print Spooler is required on servers and domain controllers; do not infer exposure from open ports alone.",
    ),
    ProtocolProfile(
        name="MS-EFSR", transport="RPC over SMB or TCP",
        default_ports=(135, 445),
        purpose="Encrypting File System remote procedure calls.",
        telemetry=("RPC endpoint telemetry", "SMB authentication logs", "Domain-controller authentication events"),
        review_notes="Review service exposure and patch state. A reachable RPC endpoint does not establish that a specific method is callable.",
    ),
    ProtocolProfile(
        name="MS-DFSNM", transport="RPC over SMB or TCP",
        default_ports=(135, 445),
        purpose="Distributed File System Namespace management.",
        telemetry=("RPC telemetry", "SMB authentication logs", "Windows security events"),
        review_notes="Review DFS Namespace role requirements and restrict RPC access to trusted management networks.",
    ),
    ProtocolProfile(
        name="LDAP", transport="TCP",
        default_ports=(389, 636),
        purpose="Directory queries and authentication.",
        telemetry=("Directory Service logs", "LDAP diagnostic logging", "Windows security events"),
        review_notes="Validate LDAP signing/channel binding policy and the applicable vendor security update. This probe does not test signing enforcement.",
    ),
)


def list_protocols() -> list[dict]:
    """Return a JSON-serializable protocol catalogue."""
    return [profile.to_dict() for profile in PROTOCOLS]
