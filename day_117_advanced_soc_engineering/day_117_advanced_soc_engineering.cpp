// Day 117: Advanced SOC Engineering; C++17 offline SOC analytics on synthetic observations.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type,time;std::vector<std::string>signals;double confidence;std::string context;};
const std::string TOPIC="Advanced SOC Engineering";
const std::map<std::string,int>WEIGHTS={{"parser_failure",12},{"duplicate_event",15},{"clock_skew",10},{"missing_asset_context",12},{"cross_source_correlation",20},{"high_confidence_detection",22},{"pipeline_lag",18}};
const std::vector<Event>DATA={Event{"SOC-117-01","pipeline:windows-endpoint","ingestion_health","2026-12-15T18:00:00Z",{"parser_failure","pipeline_lag"},0.94,"Synthetic telemetry source has increased parser rejection and a delayed event backlog."},
Event{"SOC-117-02","incident-correlation:INC-77","correlation","2026-12-15T18:03:00Z",{"cross_source_correlation","high_confidence_detection"},0.91,"A synthetic endpoint event and identity event support a single investigation hypothesis."},
Event{"SOC-117-03","pipeline:cloud-audit","data_quality","2026-12-15T18:08:00Z",{"duplicate_event","clock_skew","missing_asset_context"},0.82,"Cloud audit records include a repeated event id, inconsistent time and incomplete asset mapping."}};
int main(){std::map<std::string,int>bands,entities;std::cout<<"Day 117: "<<TOPIC<<"\nSynthetic offline data; no live actions.\n";
 for(const auto&e:DATA){int p=0;for(const auto&s:e.signals){auto it=WEIGHTS.find(s);if(it!=WEIGHTS.end())p+=it->second;}
 double n=std::min(100.0,p*e.confidence);std::string b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands[b]++;entities[e.entity]++;
 std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n  "<<e.context<<"\n";}
 std::cout<<"\nPriority summary\n";for(auto&x:bands)std::cout<<x.first<<": "<<x.second<<"\n";
 std::cout<<"Distinct entities: "<<entities.size()<<"\n";return 0;}
