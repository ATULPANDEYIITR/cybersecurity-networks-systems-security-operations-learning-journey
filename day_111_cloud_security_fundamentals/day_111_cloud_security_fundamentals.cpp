// Day 111: Cloud Security Fundamentals. C++17 offline defensive scoring, synthetic records only.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type,time;std::vector<std::string> signals;double confidence;std::string context;};
const std::string TOPIC="Cloud Security Fundamentals";
const std::map<std::string,int> WEIGHTS={ {"public_storage",30},
 {"broad_admin_role",25},
 {"audit_logging_disabled",30},
 {"unencrypted_storage",15},
 {"unrestricted_ingress",20},
 {"stale_credential",18},
 {"mfa_missing",20}};
const std::vector<Event> DATA={ Event{"CLD-111-01","storage-finance-archive","cloud_asset_review","2026-12-15T12:00:00Z",{"public_storage","unencrypted_storage"},0.98,"Synthetic object-storage inventory shows public-read configuration and no encryption flag."},
 Event{"CLD-111-02","role-automation-admin","iam_policy_review","2026-12-15T12:10:00Z",{"broad_admin_role","mfa_missing"},0.90,"Automation identity has wildcard administrative scope and no MFA exemption review."},
 Event{"CLD-111-03","vnet-shared-services","network_configuration_review","2026-12-15T12:16:00Z",{"unrestricted_ingress","audit_logging_disabled"},0.87,"An ingress rule is broader than the approved baseline and flow logging is disabled."}};
double score(const Event& e){int n=0;for(const auto&s:e.signals){auto it=WEIGHTS.find(s);if(it!=WEIGHTS.end())n+=it->second;}return std::min(100.0,n*e.confidence);}
std::string band(double n){return n>=70?"HIGH":n>=40?"MEDIUM":"LOW";}
int main(){
 std::map<std::string,int> counts,entities;
 std::cout<<"Day 111: "<<TOPIC<<"\nSynthetic offline dataset; no live actions.\n";
 for(const auto&e:DATA){double n=score(e);std::string b=band(n);++counts[b];++entities[e.entity];
  std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n";
  std::cout<<"  "<<e.context<<"\n";
 }
 std::cout<<"\nSummary\n";for(const auto&p:counts)std::cout<<p.first<<": "<<p.second<<"\n";
 std::cout<<"Distinct entities: "<<entities.size()<<"\n";
 std::cout<<"Scores prioritize review and are not conclusive verdicts.\n";
 return 0;
}
