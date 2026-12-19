#!/usr/bin/env python3
"""Day 119: Enterprise Security Simulation; offline defensive exercise analytics over invented records."""
import argparse,json
from collections import Counter,defaultdict
from pathlib import Path
DAY=119;TOPIC="Enterprise Security Simulation";MODE="enterprise_security_simulation"
DATA=json.loads(r'''[{"id":"SIM-119-01","entity":"incident:ENT-9001","event_type":"identity_alert","observed_at":"2026-12-15T20:00:00Z","confidence":0.88,"signals":["suspicious_auth_chain","confirmed_user_report"],"context":"Tabletop inject: service owner reports an unexpected authentication prompt and identity telemetry shows a rare sign-in sequence.","attributes":{"incident_id":"ENT-9001","phase":"identification","asset":"identity-tenant","owner":"identity-team","severity_candidate":"HIGH"}},{"id":"SIM-119-02","entity":"incident:ENT-9001","event_type":"endpoint_alert","observed_at":"2026-12-15T20:08:00Z","confidence":0.91,"signals":["endpoint_execution","lateral_movement_indicator"],"context":"Tabletop inject: synthetic EDR events link an unfamiliar process alert to a second managed host; no operational attack steps are provided.","attributes":{"incident_id":"ENT-9001","phase":"scoping","asset":"managed-host-22","owner":"endpoint-team","severity_candidate":"HIGH"}},{"id":"SIM-119-03","entity":"incident:ENT-9001","event_type":"data_access_alert","observed_at":"2026-12-15T20:16:00Z","confidence":0.83,"signals":["data_access_anomaly","exfiltration_indicator"],"context":"Tabletop inject: data-access volume and destination metadata require validation before declaring data exfiltration.","attributes":{"incident_id":"ENT-9001","phase":"impact_assessment","asset":"data-warehouse","owner":"data-platform","severity_candidate":"CRITICAL"}}]''')
WEIGHTS=json.loads(r'''{"suspicious_auth_chain":20,"endpoint_execution":20,"lateral_movement_indicator":25,"data_access_anomaly":20,"exfiltration_indicator":25,"confirmed_user_report":12}''')
MEANINGS=json.loads(r'''{"suspicious_auth_chain":"A sequence of identity events needs investigation","endpoint_execution":"Endpoint telemetry contains an unusual execution indicator","lateral_movement_indicator":"Cross-host activity is consistent with lateral movement and requires validation","data_access_anomaly":"A data-access pattern differs from the established baseline","exfiltration_indicator":"Synthetic volume or destination metadata warrants data-loss review","confirmed_user_report":"A user or service owner supplied corroborating evidence"}''')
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
