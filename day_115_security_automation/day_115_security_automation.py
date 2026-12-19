#!/usr/bin/env python3
"""Day 115: Security Automation; defensive assessment over synthetic offline data."""
import argparse,json,ipaddress,re
from collections import Counter
from pathlib import Path
DAY=115; TOPIC="Security Automation"; MODE="security_automation"
DATA=json.loads(r'''[{"id":"IOC-115-01","entity":"indicator:203.0.113.77","event_type":"ioc_ingest","observed_at":"2026-12-15T16:00:00Z","confidence":0.91,"signals":["high_confidence_feed_match"],"context":"Reserved documentation IP from a mock feed; never connect to it. Used only to test parsing and enrichment.","attributes":{"indicator_type":"ipv4","value":"203.0.113.77","feed":"training-feed-a","feed_confidence":91,"source_ref":"SIM-THREAT-001"}},{"id":"IOC-115-02","entity":"indicator:updates.example.invalid","event_type":"ioc_ingest","observed_at":"2026-12-15T16:02:00Z","confidence":0.84,"signals":["malicious_domain_indicator","conflicting_enrichment"],"context":"Reserved example domain has conflicting synthetic classifications across two mock feeds.","attributes":{"indicator_type":"domain","value":"updates.example.invalid","feed":"training-feed-b","feed_confidence":84,"source_ref":"SIM-THREAT-002"}},{"id":"IOC-115-03","entity":"indicator:sha256:dddd","event_type":"ioc_ingest","observed_at":"2026-12-15T16:03:00Z","confidence":0.4,"signals":["malformed_ioc","missing_provenance"],"context":"The supplied digest is too short and has no source provenance; quarantine it from enrichment.","attributes":{"indicator_type":"sha256","value":"abcd1234","feed":"unknown","feed_confidence":40,"source_ref":null}},{"id":"IOC-115-04","entity":"indicator:203.0.113.77","event_type":"ioc_ingest","observed_at":"2026-12-15T16:04:00Z","confidence":0.7,"signals":["duplicate_indicator"],"context":"Duplicate ingestion should not create a second downstream alert.","attributes":{"indicator_type":"ipv4","value":"203.0.113.77","feed":"training-feed-a","feed_confidence":70,"source_ref":"SIM-THREAT-001"}}]''')
WEIGHTS=json.loads(r'''{"malformed_ioc":15,"duplicate_indicator":8,"high_confidence_feed_match":25,"conflicting_enrichment":10,"missing_provenance":12,"malicious_domain_indicator":20}''')
MEANINGS=json.loads(r'''{"malformed_ioc":"Indicator fails type-specific validation","duplicate_indicator":"Indicator is repeated and should be deduplicated","high_confidence_feed_match":"A mock feed reports a high-confidence match","conflicting_enrichment":"Enrichment sources disagree and require review","missing_provenance":"No reliable source metadata accompanies the indicator","malicious_domain_indicator":"A synthetic reputation feed flags a domain for review"}''')
def risk_band(n): return "HIGH" if n>=70 else "MEDIUM" if n>=40 else "LOW"
def assess(row):
    points=sum(WEIGHTS.get(s,0) for s in row["signals"])
    n=round(min(100,points*row["confidence"]),2)
    return {**row,"risk_score":n,"priority":risk_band(n),
      "matched_signals":[{"code":s,"weight":WEIGHTS.get(s,0),"meaning":MEANINGS.get(s,"Unknown")} for s in row["signals"]]}
def valid_ioc(kind,value):
    value=str(value or "").strip()
    if kind in ("ipv4","ipv6","ip"):
        try: ipaddress.ip_address(value); return True
        except ValueError: return False
    if kind=="sha256": return bool(re.fullmatch(r"[a-fA-F0-9]{64}",value))
    if kind=="domain": return bool(re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}",value))
    return False
def topic_summary():
    if MODE=="security_automation":
        seen=set();items=[]
        for row in DATA:
            a=row.get("attributes") or {};kind=a.get("indicator_type","");value=str(a.get("value") or "").strip()
            key=(kind.lower(),value.lower())
            items.append({"id":row["id"],"kind":kind,"value":value,"valid_syntax":valid_ioc(kind,value),"duplicate":key in seen})
            seen.add(key)
        return {"indicators":items,"unique_count":len(seen)}
    return {"namespace_counts":dict(Counter((r.get("attributes") or {}).get("namespace","unknown") for r in DATA)),
            "workload_or_role_count":len({r["entity"] for r in DATA})}
def main():
    p=argparse.ArgumentParser(description=TOPIC);p.add_argument("--output");a=p.parse_args()
    results=[assess(r) for r in DATA]
    report={"day":DAY,"topic":TOPIC,"mode":MODE,"source":"synthetic offline training observations",
      "safety":"No live cluster, endpoint, cloud account or external intelligence source is contacted.",
      "summary":{"count":len(results),"priority_counts":dict(Counter(r["priority"] for r in results))},
      "topic_summary":topic_summary(),"assessments":results}
    text=json.dumps(report,indent=2)
    if a.output:
        target=Path(a.output)
        if target.exists(): raise SystemExit("Refusing to overwrite "+str(target))
        target.write_text(text+chr(10),encoding="utf-8")
    print(text)
if __name__=="__main__":main()
