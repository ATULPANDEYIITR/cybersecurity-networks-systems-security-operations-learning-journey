#!/usr/bin/env python3
"""
Day 120: Final Cybersecurity Capstone
A defensive SOC-lab readiness assessor built from synthetic control observations.

The project brings together telemetry, identity, detection, response, forensics,
recovery, automation, governance and reporting. It is an offline checklist aid.
It does not connect to a SIEM, cloud account, endpoint or external service.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

DAY=120
TOPIC="Final Cybersecurity Capstone"
OBSERVATIONS=json.loads(r'''[{"id":"CAP-120-01","entity":"control:telemetry-onboarding","event_type":"capstone_control","observed_at":"2026-12-15T21:00:00Z","confidence":0.95,"signals":["missing_log_source","coverage_gap"],"context":"Capstone review finds cloud audit logs and one network sensor are not connected to the SIEM.","attributes":{"control":"telemetry_onboarding","owner":"soc-engineering","status":"PARTIAL","evidence_ref":"architecture-review-01","acceptance_test":"all critical sources report healthy ingestion"}},{"id":"CAP-120-02","entity":"control:identity-hardening","event_type":"capstone_control","observed_at":"2026-12-15T21:05:00Z","confidence":0.92,"signals":["mfa_gap","runbook_missing","access_review_overdue"],"context":"A privileged identity control, the identity-compromise response runbook and access review require completion.","attributes":{"control":"identity_hardening","owner":"iam-team","status":"PARTIAL","evidence_ref":"iam-review-02","acceptance_test":"MFA enforced and privileged groups reviewed"}},{"id":"CAP-120-03","entity":"control:incident-recovery","event_type":"capstone_control","observed_at":"2026-12-15T21:10:00Z","confidence":0.85,"signals":["backup_not_tested","detection_untested"],"context":"The recovery path has not been restore-tested and one high-priority detection lacks validation evidence.","attributes":{"control":"incident_recovery","owner":"platform-security","status":"NOT_DONE","evidence_ref":null,"acceptance_test":"restore exercise and detection replay signed off"}},{"id":"CAP-120-04","entity":"control:evidence-governance","event_type":"capstone_control","observed_at":"2026-12-15T21:15:00Z","confidence":0.2,"signals":[],"context":"Evidence retention, access control, chain-of-custody template and report review are documented and signed off.","attributes":{"control":"evidence_governance","owner":"incident-response","status":"DONE","evidence_ref":"evidence-governance-04","acceptance_test":"retention and evidence handling procedure approved"}},{"id":"CAP-120-05","entity":"control:detection-engineering","event_type":"capstone_control","observed_at":"2026-12-15T21:20:00Z","confidence":0.75,"signals":["coverage_gap","retention_gap"],"context":"Detection coverage exists for endpoint events but network and cloud telemetry retention is shorter than the capstone objective.","attributes":{"control":"detection_engineering","owner":"detection-team","status":"PARTIAL","evidence_ref":"detection-matrix-05","acceptance_test":"coverage mapped, tested and retained for policy duration"}}]''')
WEIGHTS=json.loads(r'''{"missing_log_source":15,"detection_untested":12,"runbook_missing":10,"backup_not_tested":12,"mfa_gap":20,"coverage_gap":15,"access_review_overdue":10,"retention_gap":8}''')
MEANINGS=json.loads(r'''{"missing_log_source":"A critical log source is not onboarded","detection_untested":"A detection has not passed a documented validation test","runbook_missing":"An incident response procedure is missing","backup_not_tested":"Recovery backup has not been restore-tested","mfa_gap":"A privileged or high-risk identity lacks required MFA","coverage_gap":"A required asset or technique area lacks measurable coverage","access_review_overdue":"A privileged access review is overdue","retention_gap":"Evidence retention does not meet the exercise policy"}''')
STATUSES={"DONE","PARTIAL","NOT_DONE","BLOCKED"}

def priority(score):
    if score>=70: return "HIGH"
    if score>=40: return "MEDIUM"
    return "LOW"

def assess_control(row):
    attrs=row.get("attributes") or {}
    status=str(attrs.get("status","UNKNOWN")).upper()
    signals=row.get("signals",[])
    raw=sum(WEIGHTS.get(code,0) for code in signals)
    score=round(min(100,raw*float(row.get("confidence",1))),2)
    return {
        **row,
        "status_valid":status in STATUSES,
        "risk_score":score,
        "priority":priority(score),
        "owner":attrs.get("owner","UNASSIGNED"),
        "evidence_present":bool(attrs.get("evidence_ref")),
        "acceptance_test":attrs.get("acceptance_test"),
        "signal_explanations":[{"code":code,"weight":WEIGHTS.get(code,0),
                                "meaning":MEANINGS.get(code,"Unknown signal")} for code in signals]
    }

def build_readiness(controls):
    counts=Counter((row.get("attributes") or {}).get("status","UNKNOWN").upper() for row in controls)
    total=len(controls)
    completed=counts.get("DONE",0)
    partial=counts.get("PARTIAL",0)
    not_done=counts.get("NOT_DONE",0)
    readiness=round(100*completed/total,2) if total else 0.0
    missing_evidence=[row["id"] for row in controls if not (row.get("attributes") or {}).get("evidence_ref")]
    return {
        "control_count":total,
        "status_counts":dict(counts),
        "completed_controls_percent":readiness,
        "open_or_partial_controls":partial+not_done+counts.get("BLOCKED",0),
        "missing_evidence_references":missing_evidence,
        "readiness_note":"Completion percentage is a simple exercise metric; it is not a certification or assurance opinion."
    }

def build_report():
    controls=[assess_control(row) for row in OBSERVATIONS]
    priorities=Counter(row["priority"] for row in controls)
    return {
        "day":DAY,
        "topic":TOPIC,
        "dataset":"synthetic capstone control register",
        "operating_policy":"offline assessment only; no live defensive actions",
        "executive_summary":{
            "controls_reviewed":len(controls),
            "high_priority_gaps":priorities.get("HIGH",0),
            "readiness":build_readiness(controls)
        },
        "technical_summary":{
            "control_owners":sorted({row["owner"] for row in controls}),
            "priority_counts":dict(priorities),
            "controls_requiring_review":[row["id"] for row in controls if row["priority"] in ("HIGH","MEDIUM")]
        },
        "control_assessments":controls
    }

def main():
    parser=argparse.ArgumentParser(description="Assess the final defensive SOC capstone register.")
    parser.add_argument("--output",help="Optional JSON report path; existing files are never overwritten.")
    args=parser.parse_args()
    rendered=json.dumps(build_report(),indent=2)
    if args.output:
        target=Path(args.output)
        if target.exists():
            raise SystemExit("Refusing to overwrite existing report: "+str(target))
        target.write_text(rendered+chr(10),encoding="utf-8")
    print(rendered)

if __name__=="__main__":
    main()
