"use strict";
/* Day 112: Cloud Monitoring; offline defensive assessment using synthetic records. */
const fs=require("node:fs"),path=require("node:path");
const DAY=112,TOPIC="Cloud Monitoring",MODE="cloud_monitoring";
const DATA=[
  {
    "id": "MON-112-01",
    "entity": "principal:svc-backup",
    "event_type": "AssumeRole",
    "observed_at": "2026-12-15T13:00:00Z",
    "confidence": 0.82,
    "signals": [
      "unusual_region",
      "unusual_api_rate"
    ],
    "context": "Synthetic cloud audit event shows a service identity outside its normal region and request profile.",
    "attributes": {
      "principal": "svc-backup",
      "source_ip": "203.0.113.14",
      "region": "region-z",
      "api": "AssumeRole",
      "result": "Success"
    }
  },
  {
    "id": "MON-112-02",
    "entity": "principal:contractor-24",
    "event_type": "PutRolePolicy",
    "observed_at": "2026-12-15T13:02:00Z",
    "confidence": 0.91,
    "signals": [
      "privilege_change",
      "access_key_created"
    ],
    "context": "A privilege policy change and access-key creation occur within the same exercise window.",
    "attributes": {
      "principal": "contractor-24",
      "source_ip": "198.51.100.21",
      "region": "region-a",
      "api": "PutRolePolicy",
      "result": "Success"
    }
  },
  {
    "id": "MON-112-03",
    "entity": "principal:unknown-test",
    "event_type": "StopAuditTrail",
    "observed_at": "2026-12-15T13:04:00Z",
    "confidence": 0.97,
    "signals": [
      "audit_trail_disabled"
    ],
    "context": "Synthetic event records an attempted change to audit collection settings.",
    "attributes": {
      "principal": "unknown-test",
      "source_ip": "192.0.2.44",
      "region": "region-a",
      "api": "StopAuditTrail",
      "result": "Denied"
    }
  },
  {
    "id": "MON-112-04",
    "entity": "principal:contractor-24",
    "event_type": "ConsoleLogin",
    "observed_at": "2026-12-15T13:06:00Z",
    "confidence": 0.8,
    "signals": [
      "failed_auth_burst"
    ],
    "context": "A synthetic authentication aggregate crosses the configured failure threshold.",
    "attributes": {
      "principal": "contractor-24",
      "source_ip": "198.51.100.21",
      "region": "region-a",
      "api": "ConsoleLogin",
      "result": "Failure"
    }
  }
];
const WEIGHTS={
  "unusual_region": 15,
  "privilege_change": 25,
  "access_key_created": 20,
  "audit_trail_disabled": 30,
  "failed_auth_burst": 20,
  "security_group_change": 18,
  "unusual_api_rate": 18
},MEANINGS={
  "unusual_region": "Activity originates from a region outside the synthetic baseline",
  "privilege_change": "A privileged role or policy changed",
  "access_key_created": "A new long-lived credential was created",
  "audit_trail_disabled": "Audit collection was disabled or modified",
  "failed_auth_burst": "Repeated authentication failures require identity review",
  "security_group_change": "A network exposure control changed",
  "unusual_api_rate": "API activity is above the exercise baseline"
};
const band=n=>n>=70?"HIGH":n>=40?"MEDIUM":"LOW";
function assess(r){const unknown=r.signals.filter(s=>WEIGHTS[s]===undefined);
 const raw=r.signals.reduce((n,s)=>n+(WEIGHTS[s]||0),0),score=Math.round(Math.min(100,raw*r.confidence)*100)/100;
 return {...r,risk_score:score,priority:band(score),unknown_signals:unknown,
 matched_signals:r.signals.map(code=>({code,weight:WEIGHTS[code]||0,meaning:MEANINGS[code]||"Unknown signal"}))};}
function summarize(rows){const groups={};for(const r of rows)(groups[r.entity]||=[]).push(r);
 if(MODE==="cloud_monitoring"){const p={},a={};for(const r of rows){const n=r.attributes?.principal||"unknown";p[n]=(p[n]||0)+1;a[r.event_type]=(a[r.event_type]||0)+1;}return {events_per_principal:p,api_actions:a};}
 return {items_per_resource:Object.fromEntries(Object.entries(groups).map(([k,v])=>[k,v.length]))};}
function main(){const args=process.argv.slice(2);let output=null;for(let i=0;i<args.length;i++){if(args[i]==="--output"&&args[i+1])output=path.resolve(args[++i]);else throw Error("Invalid argument: "+args[i]);}
 const out=JSON.stringify({day:DAY,topic:TOPIC,mode:MODE,source:"synthetic/offline training data",safety:"No cloud account is queried or modified; no external connection is made.",summary:{total:DATA.length,priorities:DATA.map(assess).reduce((a,r)=>{a[r.priority]=(a[r.priority]||0)+1;return a;},{})},topic_summary:summarize(DATA),assessments:DATA.map(assess)},null,2);
 if(output){if(fs.existsSync(output))throw Error("Refusing to overwrite "+output);fs.writeFileSync(output,out+"\n",{flag:"wx",mode:0o600});}console.log(out);}
try{main();}catch(e){console.error(e.message);process.exitCode=1;}
