#!/usr/bin/env python3
"""Day 111: Cloud Security Fundamentals. Offline defensive assessment over synthetic records only."""
import argparse, json
from collections import Counter, defaultdict
from pathlib import Path

DAY=111
TOPIC="Cloud Security Fundamentals"
MODE="cloud_security_fundamentals"
OBSERVATIONS=json.loads(r'''[{"id":"CLD-111-01","entity":"storage-finance-archive","event_type":"cloud_asset_review","observed_at":"2026-12-15T12:00:00Z","confidence":0.98,"signals":["public_storage","unencrypted_storage"],"context":"Synthetic object-storage inventory shows public-read configuration and no encryption flag.","attributes":{"provider":"provider-neutral","resource_type":"object_storage","environment":"production","owner":"finance-platform"}},{"id":"CLD-111-02","entity":"role-automation-admin","event_type":"iam_policy_review","observed_at":"2026-12-15T12:10:00Z","confidence":0.9,"signals":["broad_admin_role","mfa_missing"],"context":"Automation identity has wildcard administrative scope and no MFA exemption review.","attributes":{"provider":"provider-neutral","resource_type":"iam_role","environment":"production","owner":"cloud-platform"}},{"id":"CLD-111-03","entity":"vnet-shared-services","event_type":"network_configuration_review","observed_at":"2026-12-15T12:16:00Z","confidence":0.87,"signals":["unrestricted_ingress","audit_logging_disabled"],"context":"An ingress rule is broader than the approved baseline and flow logging is disabled.","attributes":{"provider":"provider-neutral","resource_type":"virtual_network","environment":"staging","owner":"network-team"}}]''')
WEIGHTS=json.loads(r'''{"public_storage":30,"broad_admin_role":25,"audit_logging_disabled":30,"unencrypted_storage":15,"unrestricted_ingress":20,"stale_credential":18,"mfa_missing":20}''')
DESCRIPTIONS=json.loads(r'''{"public_storage":"Storage resource is configured for public access","broad_admin_role":"Identity role grants broader permissions than required","audit_logging_disabled":"A required audit source is disabled or absent","unencrypted_storage":"Sensitive data store lacks an encryption control","unrestricted_ingress":"Network rule allows traffic from an overly broad source range","stale_credential":"Credential age exceeds the example policy threshold","mfa_missing":"Privileged identity lacks the required MFA control"}''')

def classify(score):
    if score >= 70: return "HIGH"
    if score >= 40: return "MEDIUM"
    return "LOW"

def assess(row):
    unknown=[s for s in row["signals"] if s not in WEIGHTS]
    points=sum(WEIGHTS.get(s,0) for s in row["signals"])
    score=round(min(100,points*row["confidence"]),2)
    return {**row,"risk_score":score,"risk_band":classify(score),
            "matched_indicators":[{"code":s,"weight":WEIGHTS.get(s,0),
             "meaning":DESCRIPTIONS.get(s,"Uncatalogued signal")} for s in row["signals"]],
            "unknown_signals":unknown,
            "analyst_note":"Corroborate with source evidence; score is a prioritization aid, not a verdict."}

def summarize(rows):
    groups=defaultdict(list)
    for row in rows: groups[row["entity"]].append(row)
    if MODE=="dynamic_malware_analysis":
        timelines={}
        for entity,events in groups.items():
            timelines[entity]=[{"time":e["observed_at"],"event":e["event_type"],
                                "signals":e["signals"],"context":e["context"]}
                               for e in sorted(events,key=lambda x:x["observed_at"])]
        return {"behavior_timelines":timelines,
                "telemetry_gaps":sum("monitoring_gap" in r["signals"] for r in rows)}
    return {"events_by_resource":{k:len(v) for k,v in groups.items()},
            "resource_count":len(groups)}

def build_report():
    results=[assess(r) for r in OBSERVATIONS]
    bands=Counter(r["risk_band"] for r in results)
    return {"day":DAY,"topic":TOPIC,"mode":MODE,
            "dataset":"synthetic offline training observations",
            "safety":"No sample execution, external network access or cloud API calls.",
            "summary":{"observations":len(results),"risk_bands":dict(bands)},
            "topic_summary":summarize(OBSERVATIONS),"assessments":results}

def main():
    parser=argparse.ArgumentParser(description=TOPIC)
    parser.add_argument("--output",help="Optional JSON report path; existing files are not overwritten")
    args=parser.parse_args()
    report=json.dumps(build_report(),indent=2)
    if args.output:
        target=Path(args.output)
        if target.exists(): raise SystemExit("Refusing to overwrite "+str(target))
        target.write_text(report+chr(10),encoding="utf-8")
    print(report)

if __name__=="__main__": main()
