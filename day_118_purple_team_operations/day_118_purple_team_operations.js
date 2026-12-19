"use strict";
/* Day 118: Purple Team Operations; synthetic tabletop/test records, offline only. */
const fs=require("node:fs"),path=require("node:path");
const DAY=118,TOPIC="Purple Team Operations",MODE="purple_team_operations";
const DATA=[
  {
    "id": "PUR-118-01",
    "entity": "test:T1059.001",
    "event_type": "purple_validation",
    "observed_at": "2026-12-15T19:00:00Z",
    "confidence": 0.95,
    "signals": [
      "successful_detection"
    ],
    "context": "Safe test record confirms expected telemetry and detection assertion. No command or payload is included.",
    "attributes": {
      "test_id": "PUR-001",
      "technique_id": "T1059.001",
      "emulation": "benign_simulated_event",
      "expected_detection": true,
      "actual_detection": true,
      "evidence_ref": "case-evidence-001"
    }
  },
  {
    "id": "PUR-118-02",
    "entity": "test:T1110",
    "event_type": "purple_validation",
    "observed_at": "2026-12-15T19:10:00Z",
    "confidence": 0.93,
    "signals": [
      "detection_gap",
      "telemetry_gap"
    ],
    "context": "Synthetic exercise indicates expected authentication detection was absent because audit telemetry was not forwarded.",
    "attributes": {
      "test_id": "PUR-002",
      "technique_id": "T1110",
      "emulation": "controlled_test_event",
      "expected_detection": true,
      "actual_detection": false,
      "evidence_ref": null
    }
  },
  {
    "id": "PUR-118-03",
    "entity": "test:T1078",
    "event_type": "purple_validation",
    "observed_at": "2026-12-15T19:20:00Z",
    "confidence": 0.76,
    "signals": [
      "false_positive",
      "control_coverage_gap"
    ],
    "context": "A benign administrator workflow triggered a broad rule while another event family remained untested.",
    "attributes": {
      "test_id": "PUR-003",
      "technique_id": "T1078",
      "emulation": "benign_admin_workflow",
      "expected_detection": false,
      "actual_detection": true,
      "evidence_ref": "case-evidence-003"
    }
  }
],WEIGHTS={
  "detection_gap": 30,
  "telemetry_gap": 20,
  "control_coverage_gap": 15,
  "false_positive": 12,
  "successful_detection": 0
},MEANINGS={
  "detection_gap": "Expected detection did not fire in the controlled exercise",
  "telemetry_gap": "Required telemetry was not collected or retained",
  "control_coverage_gap": "No tested control maps to the planned behavior",
  "false_positive": "Detection fired for a benign validation event",
  "successful_detection": "Expected detection fired and supporting evidence was captured"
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
