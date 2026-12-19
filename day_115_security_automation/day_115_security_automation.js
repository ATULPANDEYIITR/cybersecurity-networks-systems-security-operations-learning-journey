"use strict";
/* Day 115: Security Automation; offline defensive analysis of synthetic data. */
const fs=require("node:fs"),path=require("node:path");
const DAY=115,TOPIC="Security Automation",MODE="security_automation";
const DATA=[
  {
    "id": "IOC-115-01",
    "entity": "indicator:203.0.113.77",
    "event_type": "ioc_ingest",
    "observed_at": "2026-12-15T16:00:00Z",
    "confidence": 0.91,
    "signals": [
      "high_confidence_feed_match"
    ],
    "context": "Reserved documentation IP from a mock feed; never connect to it. Used only to test parsing and enrichment.",
    "attributes": {
      "indicator_type": "ipv4",
      "value": "203.0.113.77",
      "feed": "training-feed-a",
      "feed_confidence": 91,
      "source_ref": "SIM-THREAT-001"
    }
  },
  {
    "id": "IOC-115-02",
    "entity": "indicator:updates.example.invalid",
    "event_type": "ioc_ingest",
    "observed_at": "2026-12-15T16:02:00Z",
    "confidence": 0.84,
    "signals": [
      "malicious_domain_indicator",
      "conflicting_enrichment"
    ],
    "context": "Reserved example domain has conflicting synthetic classifications across two mock feeds.",
    "attributes": {
      "indicator_type": "domain",
      "value": "updates.example.invalid",
      "feed": "training-feed-b",
      "feed_confidence": 84,
      "source_ref": "SIM-THREAT-002"
    }
  },
  {
    "id": "IOC-115-03",
    "entity": "indicator:sha256:dddd",
    "event_type": "ioc_ingest",
    "observed_at": "2026-12-15T16:03:00Z",
    "confidence": 0.4,
    "signals": [
      "malformed_ioc",
      "missing_provenance"
    ],
    "context": "The supplied digest is too short and has no source provenance; quarantine it from enrichment.",
    "attributes": {
      "indicator_type": "sha256",
      "value": "abcd1234",
      "feed": "unknown",
      "feed_confidence": 40,
      "source_ref": null
    }
  },
  {
    "id": "IOC-115-04",
    "entity": "indicator:203.0.113.77",
    "event_type": "ioc_ingest",
    "observed_at": "2026-12-15T16:04:00Z",
    "confidence": 0.7,
    "signals": [
      "duplicate_indicator"
    ],
    "context": "Duplicate ingestion should not create a second downstream alert.",
    "attributes": {
      "indicator_type": "ipv4",
      "value": "203.0.113.77",
      "feed": "training-feed-a",
      "feed_confidence": 70,
      "source_ref": "SIM-THREAT-001"
    }
  }
],WEIGHTS={
  "malformed_ioc": 15,
  "duplicate_indicator": 8,
  "high_confidence_feed_match": 25,
  "conflicting_enrichment": 10,
  "missing_provenance": 12,
  "malicious_domain_indicator": 20
},MEANINGS={
  "malformed_ioc": "Indicator fails type-specific validation",
  "duplicate_indicator": "Indicator is repeated and should be deduplicated",
  "high_confidence_feed_match": "A mock feed reports a high-confidence match",
  "conflicting_enrichment": "Enrichment sources disagree and require review",
  "missing_provenance": "No reliable source metadata accompanies the indicator",
  "malicious_domain_indicator": "A synthetic reputation feed flags a domain for review"
};
const riskBand=n=>n>=70?"HIGH":n>=40?"MEDIUM":"LOW";
function assess(r){const points=r.signals.reduce((n,s)=>n+(WEIGHTS[s]||0),0),score=Math.round(Math.min(100,points*r.confidence)*100)/100;
 return {...r,risk_score:score,priority:riskBand(score),matched_signals:r.signals.map(code=>({code,weight:WEIGHTS[code]||0,meaning:MEANINGS[code]||"Unknown"}))};}
function validIoc(type,value){const v=String(value||"").trim();
 if(type==="ipv4"||type==="ip"){const p=v.split(".");return p.length===4&&p.every(x=>/^\d{1,3}$/.test(x)&&Number(x)<=255);}
 if(type==="ipv6")return /^[0-9a-f:]+$/i.test(v)&&v.includes(":");
 if(type==="sha256")return /^[a-f0-9]{64}$/i.test(v);
 if(type==="domain")return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v);
 return false;}
function topicSummary(){
 if(MODE==="security_automation"){const seen=new Set(),indicators=DATA.map(r=>{const a=r.attributes||{},kind=String(a.indicator_type||"").toLowerCase(),value=String(a.value||"").trim(),key=kind+":"+value.toLowerCase(),duplicate=seen.has(key);seen.add(key);return {id:r.id,kind,value,valid_syntax:validIoc(kind,value),duplicate};});return {indicators,unique_count:seen.size};}
 const counts={};for(const r of DATA){const n=r.attributes?.namespace||"unknown";counts[n]=(counts[n]||0)+1;}
 return {namespace_counts:counts,workload_or_role_count:new Set(DATA.map(r=>r.entity)).size};
}
function main(){const args=process.argv.slice(2);let output=null;for(let i=0;i<args.length;i++){if(args[i]==="--output"&&args[i+1])output=path.resolve(args[++i]);else throw Error("Invalid argument: "+args[i]);}
 const assessed=DATA.map(assess),priorities={};for(const r of assessed)priorities[r.priority]=(priorities[r.priority]||0)+1;
 const text=JSON.stringify({day:DAY,topic:TOPIC,mode:MODE,source:"synthetic offline training observations",safety:"No live cluster, endpoint, cloud account or external intelligence source is contacted.",summary:{count:assessed.length,priority_counts:priorities},topic_summary:topicSummary(),assessments:assessed},null,2);
 if(output){if(fs.existsSync(output))throw Error("Refusing to overwrite "+output);fs.writeFileSync(output,text+"\n",{flag:"wx",mode:0o600});}console.log(text);}
try{main();}catch(e){console.error(e.message);process.exitCode=1;}
