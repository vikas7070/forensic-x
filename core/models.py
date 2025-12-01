# path: forensic-x/core/models.py
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Event:
    ts: dt.datetime
    host: str
    user: str
    src_ip: Optional[str]
    event_type: str        # AUTH_FAIL, AUTH_SUCCESS, SUDO_CMD, UNKNOWN
    command: Optional[str] = None
    raw: str = ""


@dataclass
class Finding:
    user: str
    src_ip: Optional[str]
    ts: dt.datetime
    category: str          # CREDENTIAL_ABUSE, ADMIN_MISUSE, MALICIOUS_PATTERN, TIME_ANOMALY
    severity: str          # LOW, MEDIUM, HIGH, CRITICAL
    title: str
    details: str
    evidence: str


@dataclass
class UserSummary:
    user: str
    total_events: int
    findings: List[Finding] = field(default_factory=list)
    risk_score: int = 0
    ips: List[str] = field(default_factory=list)


@dataclass
class ForensicReport:
    users: Dict[str, UserSummary]
    generated_at: dt.datetime
