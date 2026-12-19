"use strict";
/* Day 116: SOAR Concepts; offline defensive analytics over synthetic data. */
const fs=require("node:fs"),path=require("node:path");
const DAY=116,TOPIC="SOAR Concepts",MODE="soar_concepts";
const DATA=[
  {
    "id": "SOAR-116-01",
    "entity": "alert-PHISH-401",
    "event_type": "playbook_alert",
    "observed_at": "2026-12-15T17:00:00Z",
    "confidence": 0.9,
    "signals": [
      "phishing_report",
      "malicious_attachment_indicator",
      "high_confidence_enrichment"
    ],
    "context": "Synthetic user-reported phishing alert; playbook enriches indicators and prepares an analyst review case.",
    "attributes": {
      "alert_id": "PHISH-401",
      "playbook": "phishing_triage_v1",
      "recommended_action": "quarantine_message_simulation",
      "approval_required": true,
      "approved": false,
      "status": "awaiting_approval"
    }
  },
  {
    "id": "SOAR-116-02",
    "entity": "alert-IAM-402",
    "event_type": "playbook_alert",
    "observed_at": "2026-12-15T17:05:00Z",
    "confidence": 0.86,
    "signals": [
      "credential_abuse",
      "approval_pending"
    ],
    "context": "Synthetic identity alert; session revocation is proposed but must remain approval-gated.",
    "attributes": {
      "alert_id": "IAM-402",
      "playbook": "identity_response_v1",
      "recommended_action": "revoke_session_simulation",
      "approval_required": true,
      "approved": false,
      "status": "awaiting_approval"
    }
  },
  {
    "id": "SOAR-116-03",
    "entity": "alert-PHISH-403",
    "event_type": "playbook_alert",
    "observed_at": "2026-12-15T17:10:00Z",
    "confidence": 0.92,
    "signals": [
      "phishing_report",
      "multiple_recipients"
    ],
    "context": "An approved training exercise demonstrates completed simulated response and records who approved it.",
    "attributes": {
      "alert_id": "PHISH-403",
      "playbook": "phishing_triage_v1",
      "recommended_action": "quarantine_message_simulation",
      "approval_required": true,
      "approved": true,
      "approved_by": "soc-lead-training",
      "status": "simulation_approved"
    }
  }
],WEIGHTS={
  "phishing_report": 10,
  "malicious_attachment_indicator": 25,
  "credential_abuse": 25,
  "multiple_recipients": 12,
  "high_confidence_enrichment": 18,
  "approval_pending": 8
},MEANINGS={
  "phishing_report": "User report initiated the workflow",
  "malicious_attachment_indicator": "Synthetic attachment reputation requires analyst review",
  "credential_abuse": "Identity telemetry suggests credential misuse",
  "multiple_recipients": "Several recipients are associated with the same exercise alert",
  "high_confidence_enrichment": "Multiple independent mock sources support enrichment",
  "approval_pending": "A response action is waiting for required human approval"
};
function score(r){const points=r.signals.reduce((n,s)=>n+(WEIGHTS[s]||0),0),value=Math.round(Math.min(100,points*r.confidence)*100)/100;
 return {...r,risk_score:value,priority:value>=70?"HIGH":value>=40?"MEDIUM":"LOW",matched_signals:r.signals.map(code=>({code,weight:WEIGHTS[code]||0,meaning:MEANINGS[code]||"Unknown"}))};}
function summarize(){
 if(MODE==="soar_concepts")return {approval_gates:DATA.map(r=>{const a=r.attributes||{},approved=Boolean(a.approved),required=a.approval_required!==false;return {alert_id:a.alert_id,action_proposal:a.recommended_action,approved,eligible_for_simulation:!required||approved,execution:"NEVER EXECUTED"};})};
 const sources={},lags=[];for(const r of DATA){const a=r.attributes||{},s=a.source||"unknown";sources[s]=(sources[s]||0)+1;lags.push(a.lag_seconds||0);}
 return {events_by_source:sources,max_observed_lag_seconds:Math.max(0,...lags),pipeline_observation_count:DATA.length};
}
function main(){const args=process.argv.slice(2);let output=null;for(let i=0;i<args.length;i++){if(args[i]==="--output"&&args[i+1])output=path.resolve(args[++i]);else throw Error("Invalid argument: "+args[i]);}
 const assessments=DATA.map(score),bands={};for(const r of assessments)bands[r.priority]=(bands[r.priority]||0)+1;
 const text=JSON.stringify({day:DAY,topic:TOPIC,mode:MODE,data:"synthetic offline exercise",safety:"No SOAR connector, endpoint, identity or telemetry API is called.",summary:{observations:assessments.length,priority_counts:bands},topic_summary:summarize(),assessments},null,2);
 if(output){if(fs.existsSync(output))throw Error("Refusing to overwrite "+output);fs.writeFileSync(output,text+"\n",{flag:"wx",mode:0o600});}console.log(text);}
try{main();}catch(e){console.error(e.message);process.exitCode=1;}
