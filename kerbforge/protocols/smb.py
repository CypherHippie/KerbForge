"""SMB posture checklist. No SMB server, authentication capture, or relay."""
def smb_review_checklist() -> list[str]:
    return [
        "Require SMB signing where operationally supported.",
        "Disable SMBv1.",
        "Restrict inbound TCP/445 to necessary network segments.",
        "Review SMB share permissions and guest access.",
        "Monitor unexpected outbound SMB connections."
    ]
