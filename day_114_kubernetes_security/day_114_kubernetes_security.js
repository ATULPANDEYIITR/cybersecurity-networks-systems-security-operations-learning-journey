"use strict";
/* Day 114: Kubernetes Security; offline defensive analysis of synthetic data. */
const fs=require("node:fs"),path=require("node:path");
const DAY=114,TOPIC="Kubernetes Security",MODE="kubernetes_security";
const DATA=[
  {
    "id": "K8S-114-01",
    "entity": "prod/payments-api",
    "event_type": "deployment_manifest_review",
    "observed_at": "2026-12-15T15:00:00Z",
    "confidence": 0.97,
    "signals": [
      "privileged_pod",
      "root_container",
      "no_resource_limits"
    ],
    "context": "Offline manifest review identifies privileged mode, a root user and missing resource limits.",
    "attributes": {
      "namespace": "prod",
      "kind": "Deployment",
      "service_account": "payments-sa",
      "host_path": false,
      "network_policy": "present"
    }
  },
  {
    "id": "K8S-114-02",
    "entity": "prod/legacy-controller",
    "event_type": "rbac_review",
    "observed_at": "2026-12-15T15:06:00Z",
    "confidence": 0.95,
    "signals": [
      "wildcard_rbac",
      "default_service_account"
    ],
    "context": "A synthetic ClusterRole allows wildcard actions and the workload uses the default service account.",
    "attributes": {
      "namespace": "prod",
      "kind": "ClusterRoleBinding",
      "service_account": "default",
      "verbs": [
        "*"
      ],
      "resources": [
        "*"
      ]
    }
  },
  {
    "id": "K8S-114-03",
    "entity": "dev/report-runner",
    "event_type": "manifest_review",
    "observed_at": "2026-12-15T15:12:00Z",
    "confidence": 0.9,
    "signals": [
      "host_path_mount",
      "secret_plaintext",
      "no_network_policy"
    ],
    "context": "Training manifest includes a hostPath mount, a placeholder secret literal and no namespace network policy.",
    "attributes": {
      "namespace": "dev",
      "kind": "Pod",
      "service_account": "default",
      "host_path": true,
      "network_policy": "missing",
      "secret_value": "REDACTED-TRAINING-PLACEHOLDER"
    }
  }
],WEIGHTS={
  "wildcard_rbac": 25,
  "privileged_pod": 30,
  "host_path_mount": 20,
  "root_container": 18,
  "no_resource_limits": 8,
  "no_network_policy": 15,
  "secret_plaintext": 25,
  "default_service_account": 12
},MEANINGS={
  "wildcard_rbac": "RBAC grants wildcard verbs or resources",
  "privileged_pod": "Pod security context permits privileged execution",
  "host_path_mount": "A workload mounts a host filesystem path",
  "root_container": "Container may run as root",
  "no_resource_limits": "CPU or memory limits are missing",
  "no_network_policy": "Namespace lacks expected network isolation policy",
  "secret_plaintext": "Sensitive value is embedded directly in manifest data",
  "default_service_account": "Workload uses the default service account without review"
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
