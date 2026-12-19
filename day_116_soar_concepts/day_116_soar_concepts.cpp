// Day 116: SOAR Concepts; C++17 offline SOC analytics on synthetic observations.
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>
struct Event{std::string id,entity,type,time;std::vector<std::string>signals;double confidence;std::string context;};
const std::string TOPIC="SOAR Concepts";
const std::map<std::string,int>WEIGHTS={{"phishing_report",10},{"malicious_attachment_indicator",25},{"credential_abuse",25},{"multiple_recipients",12},{"high_confidence_enrichment",18},{"approval_pending",8}};
const std::vector<Event>DATA={Event{"SOAR-116-01","alert-PHISH-401","playbook_alert","2026-12-15T17:00:00Z",{"phishing_report","malicious_attachment_indicator","high_confidence_enrichment"},0.9,"Synthetic user-reported phishing alert; playbook enriches indicators and prepares an analyst review case."},
Event{"SOAR-116-02","alert-IAM-402","playbook_alert","2026-12-15T17:05:00Z",{"credential_abuse","approval_pending"},0.86,"Synthetic identity alert; session revocation is proposed but must remain approval-gated."},
Event{"SOAR-116-03","alert-PHISH-403","playbook_alert","2026-12-15T17:10:00Z",{"phishing_report","multiple_recipients"},0.92,"An approved training exercise demonstrates completed simulated response and records who approved it."}};
int main(){std::map<std::string,int>bands,entities;std::cout<<"Day 116: "<<TOPIC<<"\nSynthetic offline data; no live actions.\n";
 for(const auto&e:DATA){int p=0;for(const auto&s:e.signals){auto it=WEIGHTS.find(s);if(it!=WEIGHTS.end())p+=it->second;}
 double n=std::min(100.0,p*e.confidence);std::string b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands[b]++;entities[e.entity]++;
 std::cout<<e.id<<" | "<<e.entity<<" | "<<e.type<<" | "<<std::fixed<<std::setprecision(2)<<n<<" | "<<b<<"\n  "<<e.context<<"\n";}
 std::cout<<"\nPriority summary\n";for(auto&x:bands)std::cout<<x.first<<": "<<x.second<<"\n";
 std::cout<<"Distinct entities: "<<entities.size()<<"\n";return 0;}
