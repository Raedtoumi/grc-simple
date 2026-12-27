#!/usr/bin/env python3
"""
conmon.py — Continuous monitoring script.
Evaluates NIST 800-53 controls against a Terraform plan or state JSON.

Usage:
  python scripts/conmon.py --demo
  python scripts/conmon.py --input plan.json
  python scripts/conmon.py --input plan.json --output evidence/conmon.json --fail-on-high
"""
import json, sys, argparse, datetime
from pathlib import Path

CONTROLS = {
    "SC-7":  "Boundary Protection",
    "SC-28": "Protection of Information at Rest",
    "AC-3":  "Access Enforcement",
    "CM-6":  "Configuration Settings",
    "AU-9":  "Protection of Audit Information",
}

REQUIRED_LABELS = {"managed_by", "environment", "compliance_scope"}


def resources(plan):
    try:
        return plan["planned_values"]["root_module"]["resources"]
    except (KeyError, TypeError):
        return []


def check(r):
    findings = []
    t = r.get("type", "")
    v = r.get("values", {})
    a = r.get("address", "unknown")

    if t == "google_compute_firewall":
        if "0.0.0.0/0" in (v.get("source_ranges") or []):
            for allow in v.get("allow", []):
                for port in allow.get("ports", []):
                    if str(port) in {"22", "3389"}:
                        findings.append(finding("SC-7", "HIGH", a, t,
                            f"Firewall exposes port {port} to 0.0.0.0/0"))

    if t == "google_storage_bucket":
        enc = v.get("encryption") or []
        if not enc or not (enc[0].get("default_kms_key_name") if enc else None):
            findings.append(finding("SC-28", "HIGH", a, t, "Missing CMEK encryption"))
        if not v.get("uniform_bucket_level_access"):
            findings.append(finding("AC-3", "HIGH", a, t,
                "uniform_bucket_level_access must be true"))
        if v.get("public_access_prevention") != "enforced":
            findings.append(finding("AC-3", "HIGH", a, t,
                "public_access_prevention must be 'enforced'"))
        for lbl in sorted(REQUIRED_LABELS - set((v.get("labels") or {}).keys())):
            findings.append(finding("CM-6", "MEDIUM", a, t, f"Missing label '{lbl}'"))

    if t == "google_logging_project_bucket_config":
        if not v.get("locked"):
            findings.append(finding("AU-9", "HIGH", a, t, "Log bucket must be locked"))

    return findings


def finding(ctrl, sev, addr, rtype, msg):
    return {
        "control_id": ctrl,
        "control_title": CONTROLS.get(ctrl, ""),
        "severity": sev,
        "resource": addr,
        "resource_type": rtype,
        "message": f"[{ctrl}] {addr}: {msg}",
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
    }


DEMO = {"planned_values": {"root_module": {"resources": [
    {"address": "google_compute_firewall.open_ssh", "type": "google_compute_firewall",
     "values": {"source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["22"]}]}},
    {"address": "google_storage_bucket.no_cmek", "type": "google_storage_bucket",
     "values": {"encryption": [], "uniform_bucket_level_access": True,
                "public_access_prevention": "enforced",
                "labels": {"managed_by": "terraform", "environment": "dev", "compliance_scope": "nist"}}},
]}}}


def evaluate(plan):
    all_findings = [f for r in resources(plan) for f in check(r)]
    high = [f for f in all_findings if f["severity"] == "HIGH"]
    return {
        "schema_version": "1.0",
        "run_timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "controls_checked": list(CONTROLS.keys()),
        "resources_evaluated": len(resources(plan)),
        "summary": {"total": len(all_findings), "high": len(high),
                    "medium": len(all_findings) - len(high)},
        "findings": all_findings,
    }


def main():
    p = argparse.ArgumentParser(description="Continuous monitoring — NIST 800-53 controls")
    p.add_argument("--input", "-i")
    p.add_argument("--output", "-o")
    p.add_argument("--demo", action="store_true")
    p.add_argument("--fail-on-high", action="store_true")
    args = p.parse_args()

    plan = DEMO if args.demo else json.loads(Path(args.input).read_text()) if args.input else None
    if plan is None:
        p.print_help(); sys.exit(0)

    result = evaluate(plan)
    out = json.dumps(result, indent=2)

    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(out)
    else:
        print(out)

    s = result["summary"]
    print(f"\nConMon: {result['resources_evaluated']} resources | HIGH: {s['high']} | MEDIUM: {s['medium']}",
          file=sys.stderr)

    if args.fail_on_high and s["high"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
