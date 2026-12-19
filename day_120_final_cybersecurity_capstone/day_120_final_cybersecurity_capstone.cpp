// Day 120: Final Cybersecurity Capstone; C++17 SOC control readiness assessment.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>
struct Event{std::string id,entity,type;std::vector<std::string>signals;double confidence;std::string context;};
const std::string TOPIC="Final Cybersecurity Capstone";
const std::map<std::string,int>WEIGHTS={{"missing_log_source",15},{"detection_untested",12},{"runbook_missing",10},{"backup_not_tested",12},{"mfa_gap",20},{"coverage_gap",15},{"access_review_overdue",10},{"retention_gap",8}};
const std::vector<Event>DATA={Event{"CAP-120-01","control:telemetry-onboarding","capstone_control",{"missing_log_source","coverage_gap"},0.95,"Capstone review finds cloud audit logs and one network sensor are not connected to the SIEM."},Event{"CAP-120-02","control:identity-hardening","capstone_control",{"mfa_gap","runbook_missing","access_review_overdue"},0.92,"A privileged identity control, the identity-compromise response runbook and access review require completion."},Event{"CAP-120-03","control:incident-recovery","capstone_control",{"backup_not_tested","detection_untested"},0.85,"The recovery path has not been restore-tested and one high-priority detection lacks validation evidence."},Event{"CAP-120-04","control:evidence-governance","capstone_control",{},0.2,"Evidence retention, access control, chain-of-custody template and report review are documented and signed off."},Event{"CAP-120-05","control:detection-engineering","capstone_control",{"coverage_gap","retention_gap"},0.75,"Detection coverage exists for endpoint events but network and cloud telemetry retention is shorter than the capstone objective."}};
int main(){
 std::map<std::string,int>priorities,statuses;std::set<std::string>owners;
 std::cout<<"Day 120: "<<TOPIC<<"\nSynthetic offline control register; no live actions.\n\n";
 for(const auto&e:DATA){int raw=0;for(const auto&s:e.signals){auto it=WEIGHTS.find(s);if(it!=WEIGHTS.end())raw+=it->second;}
  double score=std::min(100.0,raw*e.confidence);std::string p=score>=70?"HIGH":score>=40?"MEDIUM":"LOW";++priorities[p];
  std::cout<<e.id<<" | "<<e.entity<<" | score="<<std::fixed<<std::setprecision(2)<<score<<" | "<<p<<"\n";
  std::cout<<"  "<<e.context<<"\n";
 }
 std::cout<<"\nPriority totals\n";for(const auto&x:priorities)std::cout<<x.first<<": "<<x.second<<"\n";
 std::cout<<"Controls reviewed: "<<DATA.size()<<"\n";
 std::cout<<"Reminder: assessment scores are not a certification or assurance opinion.\n";
 return 0;
}
