// Day 113: Container Security; C++17 defensive scoring over synthetic records; offline only.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type;double confidence;std::string context;};
const std::string TOPIC="Container Security";
const std::map<std::string,int> WEIGHTS={{"latest_tag",8},{"privileged_container",30},{"root_user",18},{"untrusted_registry",20},{"no_healthcheck",5},{"secret_in_layer",30},{"excessive_capabilities",25},{"outdated_base_image",12}};
const std::vector<Event> DATA={Event{"IMG-113-01","registry.example.invalid/payments-api:latest","image_posture",0.94,"Synthetic image metadata uses a mutable tag, defaults to root and references an outdated base-image family."},
Event{"IMG-113-02","registry.example.invalid/worker:v2.4","runtime_posture",0.96,"A synthetic runtime profile requests privileged mode and capabilities outside the approved allowlist."},
Event{"IMG-113-03","public-registry.invalid/demo:1.0","build_review",0.88,"Mock scanner metadata reports an unapproved source and a possible credential string in a historical layer."}};
int main(){std::map<std::string,int> bands,entities;std::cout<<"Day 113: "<<TOPIC<<"\nSynthetic/offline data only.\n";
 for(const auto&e:DATA){int points=0;for(const auto&p:WEIGHTS)if(e.context.find(p.first)!=std::string::npos)points+=p.second;
 double n=std::min(100.0,points*e.confidence);std::string b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";++bands[b];++entities[e.entity];
 std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n  "<<e.context<<"\n";}
 std::cout<<"\nSummary\n";for(const auto&p:bands)std::cout<<p.first<<": "<<p.second<<"\n";std::cout<<"Entities: "<<entities.size()<<"\n";return 0;}
