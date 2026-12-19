// Day 112: Cloud Monitoring; C++17 defensive scoring over synthetic records; offline only.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type;double confidence;std::string context;};
const std::string TOPIC="Cloud Monitoring";
const std::map<std::string,int> WEIGHTS={{"unusual_region",15},{"privilege_change",25},{"access_key_created",20},{"audit_trail_disabled",30},{"failed_auth_burst",20},{"security_group_change",18},{"unusual_api_rate",18}};
const std::vector<Event> DATA={Event{"MON-112-01","principal:svc-backup","AssumeRole",0.82,"Synthetic cloud audit event shows a service identity outside its normal region and request profile."},
Event{"MON-112-02","principal:contractor-24","PutRolePolicy",0.91,"A privilege policy change and access-key creation occur within the same exercise window."},
Event{"MON-112-03","principal:unknown-test","StopAuditTrail",0.97,"Synthetic event records an attempted change to audit collection settings."},
Event{"MON-112-04","principal:contractor-24","ConsoleLogin",0.8,"A synthetic authentication aggregate crosses the configured failure threshold."}};
int main(){std::map<std::string,int> bands,entities;std::cout<<"Day 112: "<<TOPIC<<"\nSynthetic/offline data only.\n";
 for(const auto&e:DATA){int points=0;for(const auto&p:WEIGHTS)if(e.context.find(p.first)!=std::string::npos)points+=p.second;
 double n=std::min(100.0,points*e.confidence);std::string b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";++bands[b];++entities[e.entity];
 std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n  "<<e.context<<"\n";}
 std::cout<<"\nSummary\n";for(const auto&p:bands)std::cout<<p.first<<": "<<p.second<<"\n";std::cout<<"Entities: "<<entities.size()<<"\n";return 0;}
