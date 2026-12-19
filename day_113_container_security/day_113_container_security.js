"use strict";
/* Day 113: Container Security; offline defensive assessment using synthetic records. */
const fs=require("node:fs"),path=require("node:path");
const DAY=113,TOPIC="Container Security",MODE="container_security";
const DATA=[
  {
    "id": "IMG-113-01",
    "entity": "registry.example.invalid/payments-api:latest",
    "event_type": "image_posture",
    "observed_at": "2026-12-15T14:00:00Z",
    "confidence": 0.94,
    "signals": [
      "latest_tag",
      "root_user",
      "outdated_base_image"
    ],
    "context": "Synthetic image metadata uses a mutable tag, defaults to root and references an outdated base-image family.",
    "attributes": {
      "registry": "registry.example.invalid",
      "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "run_as": "root",
      "base_image": "old-runtime",
      "sbom_present": true
    }
  },
  {
    "id": "IMG-113-02",
    "entity": "registry.example.invalid/worker:v2.4",
    "event_type": "runtime_posture",
    "observed_at": "2026-12-15T14:05:00Z",
    "confidence": 0.96,
    "signals": [
      "privileged_container",
      "excessive_capabilities"
    ],
    "context": "A synthetic runtime profile requests privileged mode and capabilities outside the approved allowlist.",
    "attributes": {
      "registry": "registry.example.invalid",
      "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "run_as": "root",
      "privileged": true,
      "sbom_present": true
    }
  },
  {
    "id": "IMG-113-03",
    "entity": "public-registry.invalid/demo:1.0",
    "event_type": "build_review",
    "observed_at": "2026-12-15T14:10:00Z",
    "confidence": 0.88,
    "signals": [
      "untrusted_registry",
      "secret_in_layer",
      "no_healthcheck"
    ],
    "context": "Mock scanner metadata reports an unapproved source and a possible credential string in a historical layer.",
    "attributes": {
      "registry": "public-registry.invalid",
      "digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "run_as": "nonroot",
      "secret_scan": "review_required",
      "sbom_present": false
    }
  }
];
const WEIGHTS={
  "latest_tag": 8,
  "privileged_container": 30,
  "root_user": 18,
  "untrusted_registry": 20,
  "no_healthcheck": 5,
  "secret_in_layer": 30,
  "excessive_capabilities": 25,
  "outdated_base_image": 12
},MEANINGS={
  "latest_tag": "Mutable latest tag weakens reproducibility",
  "privileged_container": "Container requests privileged host-level access",
  "root_user": "Workload runs as root without documented need",
  "untrusted_registry": "Image source is not in the approved registry set",
  "no_healthcheck": "No health-check metadata is configured",
  "secret_in_layer": "Build metadata indicates a possible secret in an image layer",
  "excessive_capabilities": "Container has capabilities beyond the required baseline",
  "outdated_base_image": "Base image is older than the maintained baseline"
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
