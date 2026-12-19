#!/usr/bin/env python3
"""Day 117: Advanced SOC Engineering; offline defensive analytics over synthetic SOC records."""
import argparse,json
from collections import Counter,defaultdict
from pathlib import Path
DAY=117; TOPIC="Advanced SOC Engineering"; MODE="advanced_soc_engineering"
DATA=json.loads(r'''[{"id":"SOC-117-01","entity":"pipeline:windows-endpoint","event_type":"ingestion_health","observed_at":"2026-12-15T18:00:00Z","confidence":0.94,"signals":["parser_failure","pipeline_lag"],"context":"Synthetic telemetry source has increased parser rejection and a delayed event backlog.","attributes":{"source":"windows_event_forwarder","event_id":"evt-7001","tenant":"enterprise-a","lag_seconds":420,"schema_version":"v2"}},{"id":"SOC-117-02","entity":"incident-correlation:INC-77","event_type":"correlation","observed_at":"2026-12-15T18:03:00Z","confidence":0.91,"signals":["cross_source_correlation","high_confidence_detection"],"context":"A synthetic endpoint event and identity event support a single investigation hypothesis.","attributes":{"source":"correlation-engine","event_id":"evt-7002","tenant":"enterprise-a","correlation_key":"user-17|host-09","sources":["edr","identity"]}},{"id":"SOC-117-03","entity":"pipeline:cloud-audit","event_type":"data_quality","observed_at":"2026-12-15T18:08:00Z","confidence":0.82,"signals":["duplicate_event","clock_skew","missing_asset_context"],"context":"Cloud audit records include a repeated event id, inconsistent time and incomplete asset mapping.","attributes":{"source":"cloud-audit","event_id":"evt-7003","tenant":"enterprise-b","lag_seconds":25,"schema_version":"v1"}}]''')
WEIGHTS=json.loads(r'''{"parser_failure":12,"duplicate_event":15,"clock_skew":10,"missing_asset_context":12,"cross_source_correlation":20,"high_confidence_detection":22,"pipeline_lag":18}''')
MEANINGS=json.loads(r'''{"parser_failure":"Event parser rejected or could not normalize a record","duplicate_event":"Duplicate event identifier detected","clock_skew":"Event timestamp falls outside expected clock-skew tolerance","missing_asset_context":"Asset inventory enrichment is missing","cross_source_correlation":"Independent sources support the same detection hypothesis","high_confidence_detection":"Detection confidence crosses the exercise threshold","pipeline_lag":"Ingestion or processing delay exceeds the service objective"}''')
def score(row):
    points=sum(WEIGHTS.get(s,0) for s in row["signals"])
    value=round(min(100,points*row["confidence"]),2)
    return {**row,"risk_score":value,"priority":"HIGH" if value>=70 else "MEDIUM" if value>=40 else "LOW",
      "matched_signals":[{"code":s,"weight":WEIGHTS.get(s,0),"meaning":MEANINGS.get(s,"Unknown")} for s in row["signals"]]}
def summarize():
    if MODE=="soar_concepts":
        return {"approval_gates":[{"alert_id":(r.get("attributes") or {}).get("alert_id"),
          "action_proposal":(r.get("attributes") or {}).get("recommended_action"),
          "approved":bool((r.get("attributes") or {}).get("approved")),
          "eligible_for_simulation":(not (r.get("attributes") or {}).get("approval_required",True)) or bool((r.get("attributes") or {}).get("approved")),
          "execution":"NEVER EXECUTED"} for r in DATA]}
    by_source=Counter((r.get("attributes") or {}).get("source","unknown") for r in DATA)
    lag=[(r.get("attributes") or {}).get("lag_seconds",0) for r in DATA]
    return {"events_by_source":dict(by_source),"max_observed_lag_seconds":max(lag,default=0),
            "pipeline_observation_count":len(DATA)}
def main():
    p=argparse.ArgumentParser(description=TOPIC);p.add_argument("--output");a=p.parse_args()
    results=[score(r) for r in DATA];bands=Counter(r["priority"] for r in results)
    report={"day":DAY,"topic":TOPIC,"mode":MODE,"data":"synthetic offline exercise",
      "safety":"No SOAR connector, endpoint, identity or telemetry API is called.",
      "summary":{"observations":len(results),"priority_counts":dict(bands)},
      "topic_summary":summarize(),"assessments":results}
    text=json.dumps(report,indent=2)
    if a.output:
        f=Path(a.output)
        if f.exists():raise SystemExit("Refusing to overwrite "+str(f))
        f.write_text(text+chr(10),encoding="utf-8")
    print(text)
if __name__=="__main__":main()
