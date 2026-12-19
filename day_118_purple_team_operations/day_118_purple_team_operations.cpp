// Day 118: Purple Team Operations; C++17 synthetic defensive exercise analyzer.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type,time;std::vector<std::string>signals;double confidence;std::string context;};
const std::string TOPIC="Purple Team Operations";
const std::map<std::string,int>WEIGHTS={{"detection_gap",30},{"telemetry_gap",20},{"control_coverage_gap",15},{"false_positive",12},{"successful_detection",0}};
const std::vector<Event>DATA={Event{"PUR-118-01","test:T1059.001","purple_validation","2026-12-15T19:00:00Z",{"successful_detection"},0.95,"Safe test record confirms expected telemetry and detection assertion. No command or payload is included."},Event{"PUR-118-02","test:T1110","purple_validation","2026-12-15T19:10:00Z",{"detection_gap","telemetry_gap"},0.93,"Synthetic exercise indicates expected authentication detection was absent because audit telemetry was not forwarded."},Event{"PUR-118-03","test:T1078","purple_validation","2026-12-15T19:20:00Z",{"false_positive","control_coverage_gap"},0.76,"A benign administrator workflow triggered a broad rule while another event family remained untested."}};
int main(){std::map<std::string,int>bands,entities;std::cout<<"Day 118: "<<TOPIC<<"\nOffline synthetic exercise data only.\n";
 for(const auto&e:DATA){int raw=0;for(const auto&s:e.signals){auto it=WEIGHTS.find(s);if(it!=WEIGHTS.end())raw+=it->second;}double n=std::min(100.0,raw*e.confidence);std::string b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands[b]++;entities[e.entity]++;
 std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n  "<<e.context<<"\n";}
 std::cout<<"\nPriority summary\n";for(const auto&x:bands)std::cout<<x.first<<": "<<x.second<<"\n";std::cout<<"Entities: "<<entities.size()<<"\n";return 0;}
