#!/usr/bin/env python3
"""Day 118: Purple Team Operations; offline defensive exercise analytics over invented records."""
import argparse,json
from collections import Counter,defaultdict
from pathlib import Path
DAY=118;TOPIC="Purple Team Operations";MODE="purple_team_operations"
DATA=json.loads(r'''[{"id":"PUR-118-01","entity":"test:T1059.001","event_type":"purple_validation","observed_at":"2026-12-15T19:00:00Z","confidence":0.95,"signals":["successful_detection"],"context":"Safe test record confirms expected telemetry and detection assertion. No command or payload is included.","attributes":{"test_id":"PUR-001","technique_id":"T1059.001","emulation":"benign_simulated_event","expected_detection":true,"actual_detection":true,"evidence_ref":"case-evidence-001"}},{"id":"PUR-118-02","entity":"test:T1110","event_type":"purple_validation","observed_at":"2026-12-15T19:10:00Z","confidence":0.93,"signals":["detection_gap","telemetry_gap"],"context":"Synthetic exercise indicates expected authentication detection was absent because audit telemetry was not forwarded.","attributes":{"test_id":"PUR-002","technique_id":"T1110","emulation":"controlled_test_event","expected_detection":true,"actual_detection":false,"evidence_ref":null}},{"id":"PUR-118-03","entity":"test:T1078","event_type":"purple_validation","observed_at":"2026-12-15T19:20:00Z","confidence":0.76,"signals":["false_positive","control_coverage_gap"],"context":"A benign administrator workflow triggered a broad rule while another event family remained untested.","attributes":{"test_id":"PUR-003","technique_id":"T1078","emulation":"benign_admin_workflow","expected_detection":false,"actual_detection":true,"evidence_ref":"case-evidence-003"}}]''')
WEIGHTS=json.loads(r'''{"detection_gap":30,"telemetry_gap":20,"control_coverage_gap":15,"false_positive":12,"successful_detection":0}''')
MEANINGS=json.loads(r'''{"detection_gap":"Expected detection did not fire in the controlled exercise","telemetry_gap":"Required telemetry was not collected or retained","control_coverage_gap":"No tested control maps to the planned behavior","false_positive":"Detection fired for a benign validation event","successful_detection":"Expected detection fired and supporting evidence was captured"}''')
def assess(row):
    raw=sum(WEIGHTS.get(s,0) for s in row["signals"])
    value=round(min(100,raw*row["confidence"]),2)
    return {**row,"risk_score":value,"priority":"HIGH" if value>=70 else "MEDIUM" if value>=40 else "LOW",
      "signal_explanations":[{"code":s,"weight":WEIGHTS.get(s,0),"meaning":MEANINGS.get(s,"Unknown")} for s in row["signals"]]}
def summary():
    if MODE=="purple_team_operations":
        expected=[r for r in DATA if (r.get("attributes") or {}).get("expected_detection")]
        found=[r for r in expected if (r.get("attributes") or {}).get("actual_detection")]
        return {"expected_detection_tests":len(expected),"detected_expected_tests":len(found),
          "coverage_rate_percent":round(100*len(found)/len(expected),2) if expected else 0,
          "missing_detection_tests":[r["id"] for r in expected if r not in found]}
    grouped=defaultdict(list)
    for r in DATA:grouped[r["entity"]].append(r)
    return {"incident_timelines":{k:[{"time":r["observed_at"],"phase":(r.get("attributes") or {}).get("phase"),"event":r["event_type"],"signals":r["signals"]} for r in sorted(v,key=lambda x:x["observed_at"])] for k,v in grouped.items()},
      "affected_assets":sorted({(r.get("attributes") or {}).get("asset","unknown") for r in DATA})}
def main():
    p=argparse.ArgumentParser(description=TOPIC);p.add_argument("--output");a=p.parse_args()
    results=[assess(r) for r in DATA];counts=Counter(r["priority"] for r in results)
    report={"day":DAY,"topic":TOPIC,"mode":MODE,"dataset":"synthetic tabletop/test records",
      "safety":"No attack commands, payloads, live system access or automated containment are included.",
      "summary":{"observations":len(results),"priority_counts":dict(counts)},
      "exercise_summary":summary(),"assessments":results}
    text=json.dumps(report,indent=2)
    if a.output:
        target=Path(a.output)
        if target.exists():raise SystemExit("Refusing to overwrite "+str(target))
        target.write_text(text+chr(10),encoding="utf-8")
    print(text)
if __name__=="__main__":main()
