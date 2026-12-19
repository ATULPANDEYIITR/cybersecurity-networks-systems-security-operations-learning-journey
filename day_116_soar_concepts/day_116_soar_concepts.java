// Day 116: SOAR Concepts; Java 17 offline SOC analytics using synthetic observations.
import java.util.*;
record Event(String id,String entity,String type,String time,List<String>signals,double confidence,String context){}
class Day116SoarConcepts{
 static final String TOPIC="SOAR Concepts";
 static final Map<String,Integer>WEIGHTS=Map.ofEntries(Map.entry("phishing_report",10),Map.entry("malicious_attachment_indicator",25),Map.entry("credential_abuse",25),Map.entry("multiple_recipients",12),Map.entry("high_confidence_enrichment",18),Map.entry("approval_pending",8));
 static final List<Event>DATA=List.of(new Event("SOAR-116-01","alert-PHISH-401","playbook_alert","2026-12-15T17:00:00Z",List.of("phishing_report","malicious_attachment_indicator","high_confidence_enrichment"),0.9,"Synthetic user-reported phishing alert; playbook enriches indicators and prepares an analyst review case."),new Event("SOAR-116-02","alert-IAM-402","playbook_alert","2026-12-15T17:05:00Z",List.of("credential_abuse","approval_pending"),0.86,"Synthetic identity alert; session revocation is proposed but must remain approval-gated."),new Event("SOAR-116-03","alert-PHISH-403","playbook_alert","2026-12-15T17:10:00Z",List.of("phishing_report","multiple_recipients"),0.92,"An approved training exercise demonstrates completed simulated response and records who approved it."));
 public static void main(String[]args){if(args.length>0){System.err.println("No external input is accepted.");System.exit(2);}
 Map<String,Integer>bands=new TreeMap<>(),entities=new TreeMap<>();System.out.println("Day 116: "+TOPIC+"\nSynthetic offline data; no live actions.\n");
 for(Event e:DATA){int p=0;for(String s:e.signals())p+=WEIGHTS.getOrDefault(s,0);double n=Math.min(100,p*e.confidence());String b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
 System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);System.out.println("  "+e.context());}
 System.out.println("\nPriority summary");bands.forEach((k,v)->System.out.println(k+": "+v));System.out.println("Distinct entities: "+entities.size());
 }
}