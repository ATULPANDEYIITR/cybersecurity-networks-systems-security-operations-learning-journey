"use strict";
/* Day 111: Cloud Security Fundamentals. Offline defensive analysis of synthetic records only. */
const fs=require("node:fs"), path=require("node:path");
const DAY=111, TOPIC="Cloud Security Fundamentals", MODE="cloud_security_fundamentals";
const DATA=[
  {
    "id": "CLD-111-01",
    "entity": "storage-finance-archive",
    "event_type": "cloud_asset_review",
    "observed_at": "2026-12-15T12:00:00Z",
    "confidence": 0.98,
    "signals": [
      "public_storage",
      "unencrypted_storage"
    ],
    "context": "Synthetic object-storage inventory shows public-read configuration and no encryption flag.",
    "attributes": {
      "provider": "provider-neutral",
      "resource_type": "object_storage",
      "environment": "production",
      "owner": "finance-platform"
    }
  },
  {
    "id": "CLD-111-02",
    "entity": "role-automation-admin",
    "event_type": "iam_policy_review",
    "observed_at": "2026-12-15T12:10:00Z",
    "confidence": 0.9,
    "signals": [
      "broad_admin_role",
      "mfa_missing"
    ],
    "context": "Automation identity has wildcard administrative scope and no MFA exemption review.",
    "attributes": {
      "provider": "provider-neutral",
      "resource_type": "iam_role",
      "environment": "production",
      "owner": "cloud-platform"
    }
  },
  {
    "id": "CLD-111-03",
    "entity": "vnet-shared-services",
    "event_type": "network_configuration_review",
    "observed_at": "2026-12-15T12:16:00Z",
    "confidence": 0.87,
    "signals": [
      "unrestricted_ingress",
      "audit_logging_disabled"
    ],
    "context": "An ingress rule is broader than the approved baseline and flow logging is disabled.",
    "attributes": {
      "provider": "provider-neutral",
      "resource_type": "virtual_network",
      "environment": "staging",
      "owner": "network-team"
    }
  }
];
const WEIGHTS={
  "public_storage": 30,
  "broad_admin_role": 25,
  "audit_logging_disabled": 30,
  "unencrypted_storage": 15,
  "unrestricted_ingress": 20,
  "stale_credential": 18,
  "mfa_missing": 20
};
const DESCRIPTIONS={
  "public_storage": "Storage resource is configured for public access",
  "broad_admin_role": "Identity role grants broader permissions than required",
  "audit_logging_disabled": "A required audit source is disabled or absent",
  "unencrypted_storage": "Sensitive data store lacks an encryption control",
  "unrestricted_ingress": "Network rule allows traffic from an overly broad source range",
  "stale_credential": "Credential age exceeds the example policy threshold",
  "mfa_missing": "Privileged identity lacks the required MFA control"
};
function classify(n){return n>=70?"HIGH":n>=40?"MEDIUM":"LOW";}
function assess(row){
 const unknown=row.signals.filter(s=>WEIGHTS[s]===undefined);
 const raw=row.signals.reduce((n,s)=>n+(WEIGHTS[s]||0),0);
 const score=Math.round(Math.min(100,raw*row.confidence)*100)/100;
 return {...row,risk_score:score,risk_band:classify(score),unknown_signals:unknown,
  matched_indicators:row.signals.map(code=>({code,weight:WEIGHTS[code]||0,meaning:DESCRIPTIONS[code]||"Uncatalogued signal"})),
  analyst_note:"Corroborate with source evidence; score is a prioritization aid, not a verdict."};
}
function summarize(rows){
 const groups={}; for(const r of rows)(groups[r.entity]||=[]).push(r);
 if(MODE==="dynamic_malware_analysis"){
  const timelines={}; let gaps=0;
  for(const [entity,events] of Object.entries(groups)){
   timelines[entity]=events.sort((a,b)=>a.observed_at.localeCompare(b.observed_at))
    .map(e=>({time:e.observed_at,event:e.event_type,signals:e.signals,context:e.context}));
   gaps+=events.filter(e=>e.signals.includes("monitoring_gap")).length;
  }
  return {behavior_timelines:timelines,telemetry_gaps:gaps};
 }
 return {events_by_resource:Object.fromEntries(Object.entries(groups).map(([k,v])=>[k,v.length])),
         resource_count:Object.keys(groups).length};
}
function buildReport(){
 const assessments=DATA.map(assess), bands={};
 for(const r of assessments)bands[r.risk_band]=(bands[r.risk_band]||0)+1;
 return {day:DAY,topic:TOPIC,mode:MODE,dataset:"synthetic offline training observations",
  safety:"No sample execution, external network access or cloud API calls.",
  summary:{observations:assessments.length,risk_bands:bands},
  topic_summary:summarize(DATA),assessments};
}
function main(){
 const args=process.argv.slice(2);let output=null;
 for(let i=0;i<args.length;i++){if(args[i]==="--output"&&args[i+1])output=path.resolve(args[++i]);else throw Error("Invalid argument: "+args[i]);}
 const result=JSON.stringify(buildReport(),null,2);
 if(output){if(fs.existsSync(output))throw Error("Refusing to overwrite "+output);fs.writeFileSync(output,result+"\n",{flag:"wx",mode:0o600});}
 console.log(result);
}
try{main();}catch(e){console.error(e.message);process.exitCode=1;}
