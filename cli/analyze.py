# path: forensic-x/cli/analyze.py
import argparse
import datetime as dt
from collections import defaultdict

from core.parser import parse_log_file
from core.detectors import (
    detect_credential_abuse,
    detect_admin_misuse,
    detect_malicious_patterns,
    detect_time_anomalies,
)
from core.scorer import build_user_summaries
from core.models import ForensicReport
from core.report import print_forensic_report, save_forensic_json


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="FORENSIC-X — Credential & Admin Misuse Forensic Engine"
    )
    p.add_argument(
        "--log",
        required=True,
        help="Path to auth/sudo log file to analyze.",
    )
    p.add_argument(
        "-o",
        "--output-json",
        help="Optional JSON report path (e.g. reports/forensic-report.json)",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()

    print(f"[+] Loading events from {args.log} ...")
    events = parse_log_file(args.log)
    if not events:
        print("[!] No events parsed from log file.")
        return

    total_events_by_user = defaultdict(int)
    for e in events:
        total_events_by_user[e.user] += 1

    print("[+] Running detectors...")
    f_cred = detect_credential_abuse(events)
    f_admin = detect_admin_misuse(events)
    f_mal = detect_malicious_patterns(events)
    f_time = detect_time_anomalies(events)

    all_findings = f_cred + f_admin + f_mal + f_time

    summaries = build_user_summaries(all_findings, total_events_by_user)

    report = ForensicReport(
        users=summaries,
        generated_at=dt.datetime.utcnow(),
    )

    print_forensic_report(report)

    if args.output_json:
        save_forensic_json(report, args.output_json)


if __name__ == "__main__":
    main()
