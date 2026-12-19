#!/usr/bin/env python3
"""Day 114: Kubernetes Security; defensive assessment over synthetic offline data."""
import argparse,json,ipaddress,re
from collections import Counter
from pathlib import Path
DAY=114; TOPIC="Kubernetes Security"; MODE="kubernetes_security"
DATA=json.loads(r'''[{"id":"K8S-114-01","entity":"prod/payments-api","event_type":"deployment_manifest_review","observed_at":"2026-12-15T15:00:00Z","confidence":0.97,"signals":["privileged_pod","root_container","no_resource_limits"],"context":"Offline manifest review identifies privileged mode, a root user and missing resource limits.","attributes":{"namespace":"prod","kind":"Deployment","service_account":"payments-sa","host_path":false,"network_policy":"present"}},{"id":"K8S-114-02","entity":"prod/legacy-controller","event_type":"rbac_review","observed_at":"2026-12-15T15:06:00Z","confidence":0.95,"signals":["wildcard_rbac","default_service_account"],"context":"A synthetic ClusterRole allows wildcard actions and the workload uses the default service account.","attributes":{"namespace":"prod","kind":"ClusterRoleBinding","service_account":"default","verbs":["*"],"resources":["*"]}},{"id":"K8S-114-03","entity":"dev/report-runner","event_type":"manifest_review","observed_at":"2026-12-15T15:12:00Z","confidence":0.9,"signals":["host_path_mount","secret_plaintext","no_network_policy"],"context":"Training manifest includes a hostPath mount, a placeholder secret literal and no namespace network policy.","attributes":{"namespace":"dev","kind":"Pod","service_account":"default","host_path":true,"network_policy":"missing","secret_value":"REDACTED-TRAINING-PLACEHOLDER"}}]''')
WEIGHTS=json.loads(r'''{"wildcard_rbac":25,"privileged_pod":30,"host_path_mount":20,"root_container":18,"no_resource_limits":8,"no_network_policy":15,"secret_plaintext":25,"default_service_account":12}''')
MEANINGS=json.loads(r'''{"wildcard_rbac":"RBAC grants wildcard verbs or resources","privileged_pod":"Pod security context permits privileged execution","host_path_mount":"A workload mounts a host filesystem path","root_container":"Container may run as root","no_resource_limits":"CPU or memory limits are missing","no_network_policy":"Namespace lacks expected network isolation policy","secret_plaintext":"Sensitive value is embedded directly in manifest data","default_service_account":"Workload uses the default service account without review"}''')
def risk_band(n): return "HIGH" if n>=70 else "MEDIUM" if n>=40 else "LOW"
def assess(row):
    points=sum(WEIGHTS.get(s,0) for s in row["signals"])
    n=round(min(100,points*row["confidence"]),2)
    return {**row,"risk_score":n,"priority":risk_band(n),
      "matched_signals":[{"code":s,"weight":WEIGHTS.get(s,0),"meaning":MEANINGS.get(s,"Unknown")} for s in row["signals"]]}
def valid_ioc(kind,value):
    value=str(value or "").strip()
    if kind in ("ipv4","ipv6","ip"):
        try: ipaddress.ip_address(value); return True
        except ValueError: return False
    if kind=="sha256": return bool(re.fullmatch(r"[a-fA-F0-9]{64}",value))
    if kind=="domain": return bool(re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}",value))
    return False
def topic_summary():
    if MODE=="security_automation":
        seen=set();items=[]
        for row in DATA:
            a=row.get("attributes") or {};kind=a.get("indicator_type","");value=str(a.get("value") or "").strip()
            key=(kind.lower(),value.lower())
            items.append({"id":row["id"],"kind":kind,"value":value,"valid_syntax":valid_ioc(kind,value),"duplicate":key in seen})
            seen.add(key)
        return {"indicators":items,"unique_count":len(seen)}
    return {"namespace_counts":dict(Counter((r.get("attributes") or {}).get("namespace","unknown") for r in DATA)),
            "workload_or_role_count":len({r["entity"] for r in DATA})}
def main():
    p=argparse.ArgumentParser(description=TOPIC);p.add_argument("--output");a=p.parse_args()
    results=[assess(r) for r in DATA]
    report={"day":DAY,"topic":TOPIC,"mode":MODE,"source":"synthetic offline training observations",
      "safety":"No live cluster, endpoint, cloud account or external intelligence source is contacted.",
      "summary":{"count":len(results),"priority_counts":dict(Counter(r["priority"] for r in results))},
      "topic_summary":topic_summary(),"assessments":results}
    text=json.dumps(report,indent=2)
    if a.output:
        target=Path(a.output)
        if target.exists(): raise SystemExit("Refusing to overwrite "+str(target))
        target.write_text(text+chr(10),encoding="utf-8")
    print(text)
if __name__=="__main__":main()
