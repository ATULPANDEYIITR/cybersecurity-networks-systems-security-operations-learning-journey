"use strict";
/* Day 119: Enterprise Security Simulation; synthetic tabletop/test records, offline only. */
const fs=require("node:fs"),path=require("node:path");
const DAY=119,TOPIC="Enterprise Security Simulation",MODE="enterprise_security_simulation";
const DATA=[
  {
    "id": "SIM-119-01",
    "entity": "incident:ENT-9001",
    "event_type": "identity_alert",
    "observed_at": "2026-12-15T20:00:00Z",
    "confidence": 0.88,
    "signals": [
      "suspicious_auth_chain",
      "confirmed_user_report"
    ],
    "context": "Tabletop inject: service owner reports an unexpected authentication prompt and identity telemetry shows a rare sign-in sequence.",
    "attributes": {
      "incident_id": "ENT-9001",
      "phase": "identification",
      "asset": "identity-tenant",
      "owner": "identity-team",
      "severity_candidate": "HIGH"
    }
  },
  {
    "id": "SIM-119-02",
    "entity": "incident:ENT-9001",
    "event_type": "endpoint_alert",
    "observed_at": "2026-12-15T20:08:00Z",
    "confidence": 0.91,
    "signals": [
      "endpoint_execution",
      "lateral_movement_indicator"
    ],
    "context": "Tabletop inject: synthetic EDR events link an unfamiliar process alert to a second managed host; no operational attack steps are provided.",
    "attributes": {
      "incident_id": "ENT-9001",
      "phase": "scoping",
      "asset": "managed-host-22",
      "owner": "endpoint-team",
      "severity_candidate": "HIGH"
    }
  },
  {
    "id": "SIM-119-03",
    "entity": "incident:ENT-9001",
    "event_type": "data_access_alert",
    "observed_at": "2026-12-15T20:16:00Z",
    "confidence": 0.83,
    "signals": [
      "data_access_anomaly",
      "exfiltration_indicator"
    ],
    "context": "Tabletop inject: data-access volume and destination metadata require validation before declaring data exfiltration.",
    "attributes": {
      "incident_id": "ENT-9001",
      "phase": "impact_assessment",
      "asset": "data-warehouse",
      "owner": "data-platform",
      "severity_candidate": "CRITICAL"
    }
  }
],WEIGHTS={
  "suspicious_auth_chain": 20,
  "endpoint_execution": 20,
  "lateral_movement_indicator": 25,
  "data_access_anomaly": 20,
  "exfiltration_indicator": 25,
  "confirmed_user_report": 12
},MEANINGS={
  "suspicious_auth_chain": "A sequence of identity events needs investigation",
  "endpoint_execution": "Endpoint telemetry contains an unusual execution indicator",
  "lateral_movement_indicator": "Cross-host activity is consistent with lateral movement and requires validation",
  "data_access_anomaly": "A data-access pattern differs from the established baseline",
  "exfiltration_indicator": "Synthetic volume or destination metadata warrants data-loss review",
  "confirmed_user_report": "A user or service owner supplied corroborating evidence"
};
function assess(r){const raw=r.signals.reduce((n,s)=>n+(WEIGHTS[s]||0),0),value=Math.round(Math.min(100,raw*r.confidence)*100)/100;
 return {...r,risk_score:value,priority:value>=70?"HIGH":value>=40?"MEDIUM":"LOW",
 signal_explanations:r.signals.map(code=>({code,weight:WEIGHTS[code]||0,meaning:MEANINGS[code]||"Unknown"}))};}
function summary(){
 if(MODE==="purple_team_operations"){const expected=DATA.filter(r=>r.attributes?.expected_detection),found=expected.filter(r=>r.attributes?.actual_detection);
 return {expected_detection_tests:expected.length,detected_expected_tests:found.length,coverage_rate_percent:expected.length?100*found.length/expected.length:0,missing_detection_tests:expected.filter(r=>!r.attributes?.actual_detection).map(r=>r.id)};}
 const by={};for(const r of DATA)(by[r.entity]||=[]).push(r);
 return {incident_timelines:Object.fromEntries(Object.entries(by).map(([k,v])=>[k,v.sort((a,b)=>a.observed_at.localeCompare(b.observed_at)).map(r=>({time:r.observed_at,phase:r.attributes?.phase,event:r.event_type,signals:r.signals}))])),
 affected_assets:[...new Set(DATA.map(r=>r.attributes?.asset||"unknown"))].sort()};
}
function main(){const args=process.argv.slice(2);let output=null;for(let i=0;i<args.length;i++){if(args[i]==="--output"&&args[i+1])output=path.resolve(args[++i]);else throw Error("Invalid argument: "+args[i]);}
 const results=DATA.map(assess),counts={};for(const r of results)counts[r.priority]=(counts[r.priority]||0)+1;
 const text=JSON.stringify({day:DAY,topic:TOPIC,mode:MODE,dataset:"synthetic tabletop/test records",safety:"No attack commands, payloads, live system access or automated containment are included.",summary:{observations:results.length,priority_counts:counts},exercise_summary:summary(),assessments:results},null,2);
 if(output){if(fs.existsSync(output))throw Error("Refusing to overwrite "+output);fs.writeFileSync(output,text+"\n",{flag:"wx",mode:0o600});}console.log(text);}
try{main();}catch(e){console.error(e.message);process.exitCode=1;}
