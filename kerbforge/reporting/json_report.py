import json
from pathlib import Path
from datetime import datetime, timezone

def write_report(path: str, *, target: dict, sections: dict) -> None:
    report = {
        "tool": "KerbForge",
        "version": "0.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "mode": "read-only",
        "sections": sections
    }
    Path(path).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
