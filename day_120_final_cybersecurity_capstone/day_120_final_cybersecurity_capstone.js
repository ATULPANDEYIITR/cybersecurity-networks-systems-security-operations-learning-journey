"use strict";
/*
 * Day 120: Final Cybersecurity Capstone
 * Offline readiness assessment of synthetic SOC control records.
 * No live SIEM/cloud/endpoint access and no containment actions.
 */
const fs=require("node:fs");
const path=require("node:path");
const DAY=120;
const TOPIC="Final Cybersecurity Capstone";
const DATA=[
  {
    "id": "CAP-120-01",
    "entity": "control:telemetry-onboarding",
    "event_type": "capstone_control",
    "observed_at": "2026-12-15T21:00:00Z",
    "confidence": 0.95,
    "signals": [
      "missing_log_source",
      "coverage_gap"
    ],
    "context": "Capstone review finds cloud audit logs and one network sensor are not connected to the SIEM.",
    "attributes": {
      "control": "telemetry_onboarding",
      "owner": "soc-engineering",
      "status": "PARTIAL",
      "evidence_ref": "architecture-review-01",
      "acceptance_test": "all critical sources report healthy ingestion"
    }
  },
  {
    "id": "CAP-120-02",
    "entity": "control:identity-hardening",
    "event_type": "capstone_control",
    "observed_at": "2026-12-15T21:05:00Z",
    "confidence": 0.92,
    "signals": [
      "mfa_gap",
      "runbook_missing",
      "access_review_overdue"
    ],
    "context": "A privileged identity control, the identity-compromise response runbook and access review require completion.",
    "attributes": {
      "control": "identity_hardening",
      "owner": "iam-team",
      "status": "PARTIAL",
      "evidence_ref": "iam-review-02",
      "acceptance_test": "MFA enforced and privileged groups reviewed"
    }
  },
  {
    "id": "CAP-120-03",
    "entity": "control:incident-recovery",
    "event_type": "capstone_control",
    "observed_at": "2026-12-15T21:10:00Z",
    "confidence": 0.85,
    "signals": [
      "backup_not_tested",
      "detection_untested"
    ],
    "context": "The recovery path has not been restore-tested and one high-priority detection lacks validation evidence.",
    "attributes": {
      "control": "incident_recovery",
      "owner": "platform-security",
      "status": "NOT_DONE",
      "evidence_ref": null,
      "acceptance_test": "restore exercise and detection replay signed off"
    }
  },
  {
    "id": "CAP-120-04",
    "entity": "control:evidence-governance",
    "event_type": "capstone_control",
    "observed_at": "2026-12-15T21:15:00Z",
    "confidence": 0.2,
    "signals": [],
    "context": "Evidence retention, access control, chain-of-custody template and report review are documented and signed off.",
    "attributes": {
      "control": "evidence_governance",
      "owner": "incident-response",
      "status": "DONE",
      "evidence_ref": "evidence-governance-04",
      "acceptance_test": "retention and evidence handling procedure approved"
    }
  },
  {
    "id": "CAP-120-05",
    "entity": "control:detection-engineering",
    "event_type": "capstone_control",
    "observed_at": "2026-12-15T21:20:00Z",
    "confidence": 0.75,
    "signals": [
      "coverage_gap",
      "retention_gap"
    ],
    "context": "Detection coverage exists for endpoint events but network and cloud telemetry retention is shorter than the capstone objective.",
    "attributes": {
      "control": "detection_engineering",
      "owner": "detection-team",
      "status": "PARTIAL",
      "evidence_ref": "detection-matrix-05",
      "acceptance_test": "coverage mapped, tested and retained for policy duration"
    }
  }
];
const WEIGHTS={
  "missing_log_source": 15,
  "detection_untested": 12,
  "runbook_missing": 10,
  "backup_not_tested": 12,
  "mfa_gap": 20,
  "coverage_gap": 15,
  "access_review_overdue": 10,
  "retention_gap": 8
};
const MEANINGS={
  "missing_log_source": "A critical log source is not onboarded",
  "detection_untested": "A detection has not passed a documented validation test",
  "runbook_missing": "An incident response procedure is missing",
  "backup_not_tested": "Recovery backup has not been restore-tested",
  "mfa_gap": "A privileged or high-risk identity lacks required MFA",
  "coverage_gap": "A required asset or technique area lacks measurable coverage",
  "access_review_overdue": "A privileged access review is overdue",
  "retention_gap": "Evidence retention does not meet the exercise policy"
};
const ALLOWED_STATUS=new Set(["DONE","PARTIAL","NOT_DONE","BLOCKED"]);

function priority(score){return score>=70?"HIGH":score>=40?"MEDIUM":"LOW";}
function assess(row){
 const attrs=row.attributes||{},status=String(attrs.status||"UNKNOWN").toUpperCase();
 const raw=row.signals.reduce((n,s)=>n+(WEIGHTS[s]||0),0);
 const score=Math.round(Math.min(100,raw*row.confidence)*100)/100;
 return {...row,status_valid:ALLOWED_STATUS.has(status),risk_score:score,priority:priority(score),
  owner:attrs.owner||"UNASSIGNED",evidence_present:Boolean(attrs.evidence_ref),
  acceptance_test:attrs.acceptance_test,
  signal_explanations:row.signals.map(code=>({code,weight:WEIGHTS[code]||0,meaning:MEANINGS[code]||"Unknown signal"}))};
}
function readiness(rows){
 const counts={};for(const r of rows){const s=String(r.attributes?.status||"UNKNOWN").toUpperCase();counts[s]=(counts[s]||0)+1;}
 const total=rows.length,done=counts.DONE||0;
 return {control_count:total,status_counts:counts,completed_controls_percent:total?100*done/total:0,
  open_or_partial_controls:(counts.PARTIAL||0)+(counts.NOT_DONE||0)+(counts.BLOCKED||0),
  missing_evidence_references:rows.filter(r=>!r.attributes?.evidence_ref).map(r=>r.id),
  readiness_note:"Completion percentage is a simple exercise metric, not a certification or assurance opinion."};
}
function buildReport(){
 const controls=DATA.map(assess),priorities={};
 for(const r of controls)priorities[r.priority]=(priorities[r.priority]||0)+1;
 return {day:DAY,topic:TOPIC,dataset:"synthetic capstone control register",
  operating_policy:"offline assessment only; no live defensive actions",
  executive_summary:{controls_reviewed:controls.length,high_priority_gaps:priorities.HIGH||0,readiness:readiness(DATA)},
  technical_summary:{control_owners:[...new Set(controls.map(r=>r.owner))].sort(),
   priority_counts:priorities,controls_requiring_review:controls.filter(r=>["HIGH","MEDIUM"].includes(r.priority)).map(r=>r.id)},
  control_assessments:controls};
}
function main(){
 const args=process.argv.slice(2);let output=null;
 for(let i=0;i<args.length;i++){if(args[i]==="--output"&&args[i+1])output=path.resolve(args[++i]);else throw Error("Invalid argument: "+args[i]);}
 const rendered=JSON.stringify(buildReport(),null,2);
 if(output){if(fs.existsSync(output))throw Error("Refusing to overwrite existing report: "+output);fs.writeFileSync(output,rendered+"\n",{flag:"wx",mode:0o600});}
 console.log(rendered);
}
try{main();}catch(e){console.error(e.message);process.exitCode=1;}
