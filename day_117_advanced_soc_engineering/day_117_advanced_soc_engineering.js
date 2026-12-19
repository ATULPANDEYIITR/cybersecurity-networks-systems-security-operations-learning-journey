"use strict";
/* Day 117: Advanced SOC Engineering; offline defensive analytics over synthetic data. */
const fs=require("node:fs"),path=require("node:path");
const DAY=117,TOPIC="Advanced SOC Engineering",MODE="advanced_soc_engineering";
const DATA=[
  {
    "id": "SOC-117-01",
    "entity": "pipeline:windows-endpoint",
    "event_type": "ingestion_health",
    "observed_at": "2026-12-15T18:00:00Z",
    "confidence": 0.94,
    "signals": [
      "parser_failure",
      "pipeline_lag"
    ],
    "context": "Synthetic telemetry source has increased parser rejection and a delayed event backlog.",
    "attributes": {
      "source": "windows_event_forwarder",
      "event_id": "evt-7001",
      "tenant": "enterprise-a",
      "lag_seconds": 420,
      "schema_version": "v2"
    }
  },
  {
    "id": "SOC-117-02",
    "entity": "incident-correlation:INC-77",
    "event_type": "correlation",
    "observed_at": "2026-12-15T18:03:00Z",
    "confidence": 0.91,
    "signals": [
      "cross_source_correlation",
      "high_confidence_detection"
    ],
    "context": "A synthetic endpoint event and identity event support a single investigation hypothesis.",
    "attributes": {
      "source": "correlation-engine",
      "event_id": "evt-7002",
      "tenant": "enterprise-a",
      "correlation_key": "user-17|host-09",
      "sources": [
        "edr",
        "identity"
      ]
    }
  },
  {
    "id": "SOC-117-03",
    "entity": "pipeline:cloud-audit",
    "event_type": "data_quality",
    "observed_at": "2026-12-15T18:08:00Z",
    "confidence": 0.82,
    "signals": [
      "duplicate_event",
      "clock_skew",
      "missing_asset_context"
    ],
    "context": "Cloud audit records include a repeated event id, inconsistent time and incomplete asset mapping.",
    "attributes": {
      "source": "cloud-audit",
      "event_id": "evt-7003",
      "tenant": "enterprise-b",
      "lag_seconds": 25,
      "schema_version": "v1"
    }
  }
],WEIGHTS={
  "parser_failure": 12,
  "duplicate_event": 15,
  "clock_skew": 10,
  "missing_asset_context": 12,
  "cross_source_correlation": 20,
  "high_confidence_detection": 22,
  "pipeline_lag": 18
},MEANINGS={
  "parser_failure": "Event parser rejected or could not normalize a record",
  "duplicate_event": "Duplicate event identifier detected",
  "clock_skew": "Event timestamp falls outside expected clock-skew tolerance",
  "missing_asset_context": "Asset inventory enrichment is missing",
  "cross_source_correlation": "Independent sources support the same detection hypothesis",
  "high_confidence_detection": "Detection confidence crosses the exercise threshold",
  "pipeline_lag": "Ingestion or processing delay exceeds the service objective"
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
