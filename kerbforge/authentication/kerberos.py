"""Kerberos assessment metadata only; does not request or export tickets."""
def summarize_kerberos_posture() -> dict:
    return {
        "protocol": "Kerberos",
        "mode": "assessment-only",
        "review": [
            "Prefer AES encryption types where supported.",
            "Review service accounts with SPNs and their password-management controls.",
            "Review delegation settings and unconstrained delegation exposure.",
            "Monitor unusual ticket-request patterns."
        ]
    }
