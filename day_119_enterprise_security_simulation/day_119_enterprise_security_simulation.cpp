// Day 119: Enterprise Security Simulation; C++17 synthetic defensive exercise analyzer.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type,time;std::vector<std::string>signals;double confidence;std::string context;};
const std::string TOPIC="Enterprise Security Simulation";
const std::map<std::string,int>WEIGHTS={{"suspicious_auth_chain",20},{"endpoint_execution",20},{"lateral_movement_indicator",25},{"data_access_anomaly",20},{"exfiltration_indicator",25},{"confirmed_user_report",12}};
const std::vector<Event>DATA={Event{"SIM-119-01","incident:ENT-9001","identity_alert","2026-12-15T20:00:00Z",{"suspicious_auth_chain","confirmed_user_report"},0.88,"Tabletop inject: service owner reports an unexpected authentication prompt and identity telemetry shows a rare sign-in sequence."},Event{"SIM-119-02","incident:ENT-9001","endpoint_alert","2026-12-15T20:08:00Z",{"endpoint_execution","lateral_movement_indicator"},0.91,"Tabletop inject: synthetic EDR events link an unfamiliar process alert to a second managed host; no operational attack steps are provided."},Event{"SIM-119-03","incident:ENT-9001","data_access_alert","2026-12-15T20:16:00Z",{"data_access_anomaly","exfiltration_indicator"},0.83,"Tabletop inject: data-access volume and destination metadata require validation before declaring data exfiltration."}};
int main(){std::map<std::string,int>bands,entities;std::cout<<"Day 119: "<<TOPIC<<"\nOffline synthetic exercise data only.\n";
 for(const auto&e:DATA){int raw=0;for(const auto&s:e.signals){auto it=WEIGHTS.find(s);if(it!=WEIGHTS.end())raw+=it->second;}double n=std::min(100.0,raw*e.confidence);std::string b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands[b]++;entities[e.entity]++;
 std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n  "<<e.context<<"\n";}
 std::cout<<"\nPriority summary\n";for(const auto&x:bands)std::cout<<x.first<<": "<<x.second<<"\n";std::cout<<"Entities: "<<entities.size()<<"\n";return 0;}
