# path: forensic-x/core/report.py
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Dict

from .models import ForensicReport, UserSummary, Finding


def print_forensic_report(report: ForensicReport) -> None:
    print("=== FORENSIC-X — Credential & Admin Abuse Forensic Report ===\n")
    print(f"Generated at: {report.generated_at.isoformat()}\n")

    if not report.users:
        print("No users or findings detected in this dataset.")
        return

    # Sort users by risk
    users_sorted = sorted(
        report.users.values(), key=lambda u: u.risk_score, reverse=True
    )

    for u in users_sorted:
        print(f"User: {u.user}")
        print(f"  Total events : {u.total_events}")
        print(f"  Risk score   : {u.risk_score}")
        if u.ips:
            print(f"  IPs seen     : {', '.join(u.ips)}")

        if not u.findings:
            print("  Findings     : None")
        else:
            print("  Findings:")
            for f in u.findings:
                ts_str = f.ts.strftime("%Y-%m-%d %H:%M:%S")
                print(
                    f"    - [{f.severity}] {f.category} at {ts_str}: {f.title}"
                )
                print(f"      Details : {f.details}")
                print(f"      Evidence: {f.evidence[:120]}")
        print("-" * 80)


def save_forensic_json(report: ForensicReport, path: str) -> None:
    data = {
        "generated_at": report.generated_at.isoformat(),
        "users": [],
    }

    for u in report.users.values():
        user_entry = {
            "user": u.user,
            "total_events": u.total_events,
            "risk_score": u.risk_score,
            "ips": u.ips,
            "findings": [],
        }
        for f in u.findings:
            user_entry["findings"].append(
                {
                    "ts": f.ts.isoformat(),
                    "category": f.category,
                    "severity": f.severity,
                    "title": f.title,
                    "details": f.details,
                    "src_ip": f.src_ip,
                    "evidence": f.evidence,
                }
            )
        data["users"].append(user_entry)

    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"[+] Forensic JSON report saved to {out.resolve()}")
