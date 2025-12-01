# path: forensic-x/core/scorer.py
from __future__ import annotations

from typing import Dict, List

from .models import Finding, UserSummary


SEVERITY_WEIGHT = {
    "LOW": 5,
    "MEDIUM": 15,
    "HIGH": 30,
    "CRITICAL": 45,
}


def build_user_summaries(findings: List[Finding], total_events_by_user: Dict[str, int]) -> Dict[str, UserSummary]:
    summaries: Dict[str, UserSummary] = {}

    for user, total in total_events_by_user.items():
        summaries[user] = UserSummary(user=user, total_events=total)

    for f in findings:
        if f.user not in summaries:
            summaries[f.user] = UserSummary(user=f.user, total_events=0)
        summaries[f.user].findings.append(f)
        weight = SEVERITY_WEIGHT.get(f.severity.upper(), 10)
        summaries[f.user].risk_score += weight

        if f.src_ip and f.src_ip not in summaries[f.user].ips:
            summaries[f.user].ips.append(f.src_ip)

    # cap risk to 100
    for s in summaries.values():
        if s.risk_score > 100:
            s.risk_score = 100

    return summaries
