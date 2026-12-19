#!/usr/bin/env python3
"""Day 113: Container Security. Defensive offline review of synthetic security observations."""
import argparse,json
from collections import Counter,defaultdict
from pathlib import Path
DAY=113; TOPIC="Container Security"; MODE="container_security"
DATA=json.loads(r'''[{"id":"IMG-113-01","entity":"registry.example.invalid/payments-api:latest","event_type":"image_posture","observed_at":"2026-12-15T14:00:00Z","confidence":0.94,"signals":["latest_tag","root_user","outdated_base_image"],"context":"Synthetic image metadata uses a mutable tag, defaults to root and references an outdated base-image family.","attributes":{"registry":"registry.example.invalid","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","run_as":"root","base_image":"old-runtime","sbom_present":true}},{"id":"IMG-113-02","entity":"registry.example.invalid/worker:v2.4","event_type":"runtime_posture","observed_at":"2026-12-15T14:05:00Z","confidence":0.96,"signals":["privileged_container","excessive_capabilities"],"context":"A synthetic runtime profile requests privileged mode and capabilities outside the approved allowlist.","attributes":{"registry":"registry.example.invalid","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","run_as":"root","privileged":true,"sbom_present":true}},{"id":"IMG-113-03","entity":"public-registry.invalid/demo:1.0","event_type":"build_review","observed_at":"2026-12-15T14:10:00Z","confidence":0.88,"signals":["untrusted_registry","secret_in_layer","no_healthcheck"],"context":"Mock scanner metadata reports an unapproved source and a possible credential string in a historical layer.","attributes":{"registry":"public-registry.invalid","digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","run_as":"nonroot","secret_scan":"review_required","sbom_present":false}}]''')
WEIGHTS=json.loads(r'''{"latest_tag":8,"privileged_container":30,"root_user":18,"untrusted_registry":20,"no_healthcheck":5,"secret_in_layer":30,"excessive_capabilities":25,"outdated_base_image":12}''')
MEANINGS=json.loads(r'''{"latest_tag":"Mutable latest tag weakens reproducibility","privileged_container":"Container requests privileged host-level access","root_user":"Workload runs as root without documented need","untrusted_registry":"Image source is not in the approved registry set","no_healthcheck":"No health-check metadata is configured","secret_in_layer":"Build metadata indicates a possible secret in an image layer","excessive_capabilities":"Container has capabilities beyond the required baseline","outdated_base_image":"Base image is older than the maintained baseline"}''')
def band(n): return "HIGH" if n>=70 else "MEDIUM" if n>=40 else "LOW"
def assess(row):
    unknown=[x for x in row["signals"] if x not in WEIGHTS]
    points=sum(WEIGHTS.get(x,0) for x in row["signals"])
    score=round(min(100,points*row["confidence"]),2)
    return {**row,"risk_score":score,"priority":band(score),"unknown_signals":unknown,
      "matched_signals":[{"code":x,"weight":WEIGHTS.get(x,0),"meaning":MEANINGS.get(x,"Unknown signal")} for x in row["signals"]]}
def summarize(rows):
    groups=defaultdict(list)
    for row in rows: groups[row["entity"]].append(row)
    if MODE=="cloud_monitoring":
        principals=Counter((r.get("attributes") or {}).get("principal","unknown") for r in rows)
        return {"events_per_principal":dict(principals),
                "api_actions":dict(Counter(r["event_type"] for r in rows))}
    return {"items_per_resource":{k:len(v) for k,v in groups.items()}}
def main():
    p=argparse.ArgumentParser(description=TOPIC);p.add_argument("--output");a=p.parse_args()
    assessed=[assess(x) for x in DATA]
    result={"day":DAY,"topic":TOPIC,"mode":MODE,"source":"synthetic/offline training data",
      "safety":"No cloud account is queried or modified; no external connection is made.",
      "summary":{"total":len(assessed),"priorities":dict(Counter(x["priority"] for x in assessed))},
      "topic_summary":summarize(DATA),"assessments":assessed}
    text=json.dumps(result,indent=2)
    if a.output:
        target=Path(a.output)
        if target.exists(): raise SystemExit("Refusing to overwrite "+str(target))
        target.write_text(text+chr(10),encoding="utf-8")
    print(text)
if __name__=="__main__":main()
