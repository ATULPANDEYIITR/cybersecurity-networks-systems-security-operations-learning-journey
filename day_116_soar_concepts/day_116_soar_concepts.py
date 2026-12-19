#!/usr/bin/env python3
"""Day 116: SOAR Concepts; offline defensive analytics over synthetic SOC records."""
import argparse,json
from collections import Counter,defaultdict
from pathlib import Path
DAY=116; TOPIC="SOAR Concepts"; MODE="soar_concepts"
DATA=json.loads(r'''[{"id":"SOAR-116-01","entity":"alert-PHISH-401","event_type":"playbook_alert","observed_at":"2026-12-15T17:00:00Z","confidence":0.9,"signals":["phishing_report","malicious_attachment_indicator","high_confidence_enrichment"],"context":"Synthetic user-reported phishing alert; playbook enriches indicators and prepares an analyst review case.","attributes":{"alert_id":"PHISH-401","playbook":"phishing_triage_v1","recommended_action":"quarantine_message_simulation","approval_required":true,"approved":false,"status":"awaiting_approval"}},{"id":"SOAR-116-02","entity":"alert-IAM-402","event_type":"playbook_alert","observed_at":"2026-12-15T17:05:00Z","confidence":0.86,"signals":["credential_abuse","approval_pending"],"context":"Synthetic identity alert; session revocation is proposed but must remain approval-gated.","attributes":{"alert_id":"IAM-402","playbook":"identity_response_v1","recommended_action":"revoke_session_simulation","approval_required":true,"approved":false,"status":"awaiting_approval"}},{"id":"SOAR-116-03","entity":"alert-PHISH-403","event_type":"playbook_alert","observed_at":"2026-12-15T17:10:00Z","confidence":0.92,"signals":["phishing_report","multiple_recipients"],"context":"An approved training exercise demonstrates completed simulated response and records who approved it.","attributes":{"alert_id":"PHISH-403","playbook":"phishing_triage_v1","recommended_action":"quarantine_message_simulation","approval_required":true,"approved":true,"approved_by":"soc-lead-training","status":"simulation_approved"}}]''')
WEIGHTS=json.loads(r'''{"phishing_report":10,"malicious_attachment_indicator":25,"credential_abuse":25,"multiple_recipients":12,"high_confidence_enrichment":18,"approval_pending":8}''')
MEANINGS=json.loads(r'''{"phishing_report":"User report initiated the workflow","malicious_attachment_indicator":"Synthetic attachment reputation requires analyst review","credential_abuse":"Identity telemetry suggests credential misuse","multiple_recipients":"Several recipients are associated with the same exercise alert","high_confidence_enrichment":"Multiple independent mock sources support enrichment","approval_pending":"A response action is waiting for required human approval"}''')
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
