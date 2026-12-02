"""NTLM assessment metadata only. No credential capture or relay functionality."""
from dataclasses import dataclass

@dataclass(frozen=True, slots=True)
class NTLMAssessment:
    protocol: str = "NTLM"
    guidance: str = (
        "Review NTLM usage, restrict where practical, and validate LDAP signing "
        "and channel-binding policies through approved configuration auditing."
    )

def summarize_ntlm_policy() -> dict:
    return {"protocol": "NTLM", "mode": "assessment-only",
            "guidance": NTLMAssessment().guidance}
