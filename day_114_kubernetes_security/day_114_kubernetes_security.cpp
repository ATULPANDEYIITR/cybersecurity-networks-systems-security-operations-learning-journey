// Day 114: Kubernetes Security; C++17 offline defensive assessment.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type,time;std::vector<std::string>signals;double confidence;std::string context;};
const std::string TOPIC="Kubernetes Security";
const std::map<std::string,int>WEIGHTS={{"wildcard_rbac",25},{"privileged_pod",30},{"host_path_mount",20},{"root_container",18},{"no_resource_limits",8},{"no_network_policy",15},{"secret_plaintext",25},{"default_service_account",12}};
const std::vector<Event>DATA={Event{"K8S-114-01","prod/payments-api","deployment_manifest_review","2026-12-15T15:00:00Z",{"privileged_pod","root_container","no_resource_limits"},0.97,"Offline manifest review identifies privileged mode, a root user and missing resource limits."},
Event{"K8S-114-02","prod/legacy-controller","rbac_review","2026-12-15T15:06:00Z",{"wildcard_rbac","default_service_account"},0.95,"A synthetic ClusterRole allows wildcard actions and the workload uses the default service account."},
Event{"K8S-114-03","dev/report-runner","manifest_review","2026-12-15T15:12:00Z",{"host_path_mount","secret_plaintext","no_network_policy"},0.9,"Training manifest includes a hostPath mount, a placeholder secret literal and no namespace network policy."}};
int main(){std::map<std::string,int>bands,entities;std::cout<<"Day 114: "<<TOPIC<<"\nSynthetic training data only.\n";
 for(const auto&e:DATA){int p=0;for(const auto&s:e.signals){auto it=WEIGHTS.find(s);if(it!=WEIGHTS.end())p+=it->second;}
 double n=std::min(100.0,p*e.confidence);std::string b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";++bands[b];++entities[e.entity];
 std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n  "<<e.context<<"\n";}
 std::cout<<"\nPriority summary\n";for(const auto&x:bands)std::cout<<x.first<<": "<<x.second<<"\n";
 std::cout<<"Entities assessed: "<<entities.size()<<"\n";return 0;}
