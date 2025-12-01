# path: forensic-x/core/detectors.py
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from typing import List, Dict

from .models import Event, Finding


def detect_credential_abuse(events: List[Event]) -> List[Finding]:
    findings: List[Finding] = []

    # Group by (user, src_ip)
    buckets: Dict[tuple, List[Event]] = defaultdict(list)
    for e in events:
        if e.event_type in ("AUTH_FAIL", "AUTH_SUCCESS"):
            key = (e.user, e.src_ip or "unknown")
            buckets[key].append(e)

    for (user, ip), evs in buckets.items():
        evs.sort(key=lambda x: x.ts)
        fails = [e for e in evs if e.event_type == "AUTH_FAIL"]
        succs = [e for e in evs if e.event_type == "AUTH_SUCCESS"]

        # Bruteforce: many failures
        if len(fails) >= 8:
            findings.append(
                Finding(
                    user=user,
                    src_ip=ip,
                    ts=fails[-1].ts,
                    category="CREDENTIAL_ABUSE",
                    severity="HIGH",
                    title="High volume authentication failures",
                    details=f"{len(fails)} failed logins for user '{user}' from {ip}",
                    evidence=fails[-1].raw,
                )
            )

        # Takeover: failures then success
        if fails and succs and succs[-1].ts > fails[0].ts:
            findings.append(
                Finding(
                    user=user,
                    src_ip=ip,
                    ts=succs[-1].ts,
                    category="CREDENTIAL_ABUSE",
                    severity="CRITICAL",
                    title="Possible account takeover",
                    details=(
                        f"Authentication succeeded for user '{user}' from {ip} "
                        f"after {len(fails)} failures in same context."
                    ),
                    evidence=succs[-1].raw,
                )
            )

    # Multiple IPs per user in short time window
    by_user: Dict[str, List[Event]] = defaultdict(list)
    for e in events:
        if e.event_type in ("AUTH_SUCCESS",):
            by_user[e.user].append(e)

    for user, evs in by_user.items():
        if len(evs) < 3:
            continue
        evs.sort(key=lambda x: x.ts)
        ips = {e.src_ip for e in evs if e.src_ip}
        if len(ips) >= 3:
            findings.append(
                Finding(
                    user=user,
                    src_ip=None,
                    ts=evs[-1].ts,
                    category="CREDENTIAL_ABUSE",
                    severity="HIGH",
                    title="User logged in from multiple IPs",
                    details=f"User '{user}' logged in from {len(ips)} distinct IPs.",
                    evidence=evs[-1].raw,
                )
            )

    return findings


SUSPICIOUS_SUDO_KEYWORDS = [
    "nc ",
    "netcat",
    "bash -i",
    "curl http",
    "wget http",
    "curl https",
    "wget https",
    "sh -c",
    "python -c",
    "socat",
    "crontab",
    "useradd",
    "adduser",
    "chmod 777",
    "chattr +i",
    "chattr -i",
]


def detect_admin_misuse(events: List[Event]) -> List[Finding]:
    findings: List[Finding] = []
    for e in events:
        if e.event_type != "SUDO_CMD" or not e.command:
            continue

        cmd = e.command.lower()
        is_root_target = "USER=root" in e.raw or "user=root" in e.raw

        severity = None
        reason = None

        if "crontab" in cmd or "systemctl enable" in cmd:
            severity = "HIGH"
            reason = "Persistence-related privileged change (cron/systemd)."
        elif any(k in cmd for k in ["useradd", "adduser"]):
            severity = "HIGH"
            reason = "New user account creation via sudo."
        elif "chmod 777" in cmd or "chattr" in cmd:
            severity = "HIGH"
            reason = "Dangerous permission or attribute change via sudo."
        elif any(k in cmd for k in ["nc ", "netcat", "socat"]):
            severity = "CRITICAL"
            reason = "Potential reverse shell or tunneling via sudo."
        elif any(k in cmd for k in ["curl http", "wget http", "curl https", "wget https"]):
            severity = "HIGH"
            reason = "Download via sudo; possible malware retrieval."

        if severity:
            findings.append(
                Finding(
                    user=e.user,
                    src_ip=e.src_ip,
                    ts=e.ts,
                    category="ADMIN_MISUSE",
                    severity=severity,
                    title="Suspicious privileged command",
                    details=f"{reason} Command: {e.command}",
                    evidence=e.raw,
                )
            )

        # Generic flag for too many sudo commands
    # Count sudo per user
    sudo_count: Dict[str, int] = defaultdict(int)
    last_sudo_event: Dict[str, Event] = {}
    for e in events:
        if e.event_type == "SUDO_CMD":
            sudo_count[e.user] += 1
            last_sudo_event[e.user] = e

    for user, count in sudo_count.items():
        if count >= 20:
            e = last_sudo_event[user]
            findings.append(
                Finding(
                    user=user,
                    src_ip=e.src_ip,
                    ts=e.ts,
                    category="ADMIN_MISUSE",
                    severity="MEDIUM",
                    title="Heavy privilege usage",
                    details=f"User '{user}' executed {count} sudo commands.",
                    evidence=e.raw,
                )
            )

    return findings


MALICIOUS_PATTERNS = [
    "nc ",
    "bash -i",
    "curl http",
    "wget http",
    "curl https",
    "wget https",
    "socat",
    "reverse shell",
    "bash -c",
    "python -c",
    "mkfifo",
]


def detect_malicious_patterns(events: List[Event]) -> List[Finding]:
    findings: List[Finding] = []

    for e in events:
        text = (e.command or "") + " " + e.raw
        lowered = text.lower()
        hits = [k for k in MALICIOUS_PATTERNS if k in lowered]
        if hits:
            findings.append(
                Finding(
                    user=e.user,
                    src_ip=e.src_ip,
                    ts=e.ts,
                    category="MALICIOUS_PATTERN",
                    severity="CRITICAL",
                    title="Malicious command pattern detected",
                    details=f"Patterns matched: {', '.join(sorted(set(hits)))}",
                    evidence=e.raw,
                )
            )

    return findings


def detect_time_anomalies(events: List[Event]) -> List[Finding]:
    findings: List[Finding] = []

    by_user: Dict[str, List[Event]] = defaultdict(list)
    for e in events:
        by_user[e.user].append(e)

    for user, evs in by_user.items():
        night_events: List[Event] = []
        for e in evs:
            hour = e.ts.hour
            if 0 <= hour < 6:
                night_events.append(e)

        if len(night_events) >= 3:
            night_events.sort(key=lambda x: x.ts)
            findings.append(
                Finding(
                    user=user,
                    src_ip=None,
                    ts=night_events[-1].ts,
                    category="TIME_ANOMALY",
                    severity="MEDIUM",
                    title="Multiple activities at unusual hours",
                    details=f"User '{user}' has {len(night_events)} events between 00:00–06:00.",
                    evidence=night_events[-1].raw,
                )
            )

    return findings
