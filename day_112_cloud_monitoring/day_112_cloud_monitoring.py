#!/usr/bin/env python3
"""Day 112: Cloud Monitoring. Defensive offline review of synthetic security observations."""
import argparse,json
from collections import Counter,defaultdict
from pathlib import Path
DAY=112; TOPIC="Cloud Monitoring"; MODE="cloud_monitoring"
DATA=json.loads(r'''[{"id":"MON-112-01","entity":"principal:svc-backup","event_type":"AssumeRole","observed_at":"2026-12-15T13:00:00Z","confidence":0.82,"signals":["unusual_region","unusual_api_rate"],"context":"Synthetic cloud audit event shows a service identity outside its normal region and request profile.","attributes":{"principal":"svc-backup","source_ip":"203.0.113.14","region":"region-z","api":"AssumeRole","result":"Success"}},{"id":"MON-112-02","entity":"principal:contractor-24","event_type":"PutRolePolicy","observed_at":"2026-12-15T13:02:00Z","confidence":0.91,"signals":["privilege_change","access_key_created"],"context":"A privilege policy change and access-key creation occur within the same exercise window.","attributes":{"principal":"contractor-24","source_ip":"198.51.100.21","region":"region-a","api":"PutRolePolicy","result":"Success"}},{"id":"MON-112-03","entity":"principal:unknown-test","event_type":"StopAuditTrail","observed_at":"2026-12-15T13:04:00Z","confidence":0.97,"signals":["audit_trail_disabled"],"context":"Synthetic event records an attempted change to audit collection settings.","attributes":{"principal":"unknown-test","source_ip":"192.0.2.44","region":"region-a","api":"StopAuditTrail","result":"Denied"}},{"id":"MON-112-04","entity":"principal:contractor-24","event_type":"ConsoleLogin","observed_at":"2026-12-15T13:06:00Z","confidence":0.8,"signals":["failed_auth_burst"],"context":"A synthetic authentication aggregate crosses the configured failure threshold.","attributes":{"principal":"contractor-24","source_ip":"198.51.100.21","region":"region-a","api":"ConsoleLogin","result":"Failure"}}]''')
WEIGHTS=json.loads(r'''{"unusual_region":15,"privilege_change":25,"access_key_created":20,"audit_trail_disabled":30,"failed_auth_burst":20,"security_group_change":18,"unusual_api_rate":18}''')
MEANINGS=json.loads(r'''{"unusual_region":"Activity originates from a region outside the synthetic baseline","privilege_change":"A privileged role or policy changed","access_key_created":"A new long-lived credential was created","audit_trail_disabled":"Audit collection was disabled or modified","failed_auth_burst":"Repeated authentication failures require identity review","security_group_change":"A network exposure control changed","unusual_api_rate":"API activity is above the exercise baseline"}''')
def band(n): return "HIGH" if n>=70 else "MEDIUM" if n>=40 else "LOW"
def assess(row):
    unknown=[x for x in row["signals"] if x not in WEIGHTS]
    points=sum(WEIGHTS.get(x,0) for x in row["signals"])
    score=round(min(100,points*row["confidence"]),2)
    return {**row,"risk_score":score,"priority":band(score),"unknown_signals":unknown,
      "matched_signals":[{"code":x,"weight":WEIGHTS.get(x,0),"meaning":MEANINGS.get(x,"Unknown signal")} for x in row["signals"]]}
def summarize(rows):
    groups=defaultdict(list)
    for row in rows: groups[row["entity"]].append(row)
    if MODE=="cloud_monitoring":
        principals=Counter((r.get("attributes") or {}).get("principal","unknown") for r in rows)
        return {"events_per_principal":dict(principals),
                "api_actions":dict(Counter(r["event_type"] for r in rows))}
    return {"items_per_resource":{k:len(v) for k,v in groups.items()}}
def main():
    p=argparse.ArgumentParser(description=TOPIC);p.add_argument("--output");a=p.parse_args()
    assessed=[assess(x) for x in DATA]
    result={"day":DAY,"topic":TOPIC,"mode":MODE,"source":"synthetic/offline training data",
      "safety":"No cloud account is queried or modified; no external connection is made.",
      "summary":{"total":len(assessed),"priorities":dict(Counter(x["priority"] for x in assessed))},
      "topic_summary":summarize(DATA),"assessments":assessed}
    text=json.dumps(result,indent=2)
    if a.output:
        target=Path(a.output)
        if target.exists(): raise SystemExit("Refusing to overwrite "+str(target))
        target.write_text(text+chr(10),encoding="utf-8")
    print(text)
if __name__=="__main__":main()
