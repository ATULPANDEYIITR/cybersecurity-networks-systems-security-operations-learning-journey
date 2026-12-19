// Day 115: Security Automation; C++17 offline defensive assessment.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type,time;std::vector<std::string>signals;double confidence;std::string context;};
const std::string TOPIC="Security Automation";
const std::map<std::string,int>WEIGHTS={{"malformed_ioc",15},{"duplicate_indicator",8},{"high_confidence_feed_match",25},{"conflicting_enrichment",10},{"missing_provenance",12},{"malicious_domain_indicator",20}};
const std::vector<Event>DATA={Event{"IOC-115-01","indicator:203.0.113.77","ioc_ingest","2026-12-15T16:00:00Z",{"high_confidence_feed_match"},0.91,"Reserved documentation IP from a mock feed; never connect to it. Used only to test parsing and enrichment."},
Event{"IOC-115-02","indicator:updates.example.invalid","ioc_ingest","2026-12-15T16:02:00Z",{"malicious_domain_indicator","conflicting_enrichment"},0.84,"Reserved example domain has conflicting synthetic classifications across two mock feeds."},
Event{"IOC-115-03","indicator:sha256:dddd","ioc_ingest","2026-12-15T16:03:00Z",{"malformed_ioc","missing_provenance"},0.4,"The supplied digest is too short and has no source provenance; quarantine it from enrichment."},
Event{"IOC-115-04","indicator:203.0.113.77","ioc_ingest","2026-12-15T16:04:00Z",{"duplicate_indicator"},0.7,"Duplicate ingestion should not create a second downstream alert."}};
int main(){std::map<std::string,int>bands,entities;std::cout<<"Day 115: "<<TOPIC<<"\nSynthetic training data only.\n";
 for(const auto&e:DATA){int p=0;for(const auto&s:e.signals){auto it=WEIGHTS.find(s);if(it!=WEIGHTS.end())p+=it->second;}
 double n=std::min(100.0,p*e.confidence);std::string b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";++bands[b];++entities[e.entity];
 std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n  "<<e.context<<"\n";}
 std::cout<<"\nPriority summary\n";for(const auto&x:bands)std::cout<<x.first<<": "<<x.second<<"\n";
 std::cout<<"Entities assessed: "<<entities.size()<<"\n";return 0;}
