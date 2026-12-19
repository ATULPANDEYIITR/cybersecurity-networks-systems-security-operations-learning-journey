// Day 120: Final Cybersecurity Capstone; Java 17 SOC control readiness assessment.
import java.util.*;
record Event(String id,String entity,String type,List<String>signals,double confidence,String context){}
class Day120FinalCybersecurityCapstone{
 static final String TOPIC="Final Cybersecurity Capstone";
 static final Map<String,Integer>WEIGHTS=Map.ofEntries(Map.entry("missing_log_source",15),Map.entry("detection_untested",12),Map.entry("runbook_missing",10),Map.entry("backup_not_tested",12),Map.entry("mfa_gap",20),Map.entry("coverage_gap",15),Map.entry("access_review_overdue",10),Map.entry("retention_gap",8));
 static final List<Event>DATA=List.of(new Event("CAP-120-01","control:telemetry-onboarding","capstone_control",List.of("missing_log_source","coverage_gap"),0.95,"Capstone review finds cloud audit logs and one network sensor are not connected to the SIEM."),new Event("CAP-120-02","control:identity-hardening","capstone_control",List.of("mfa_gap","runbook_missing","access_review_overdue"),0.92,"A privileged identity control, the identity-compromise response runbook and access review require completion."),new Event("CAP-120-03","control:incident-recovery","capstone_control",List.of("backup_not_tested","detection_untested"),0.85,"The recovery path has not been restore-tested and one high-priority detection lacks validation evidence."),new Event("CAP-120-04","control:evidence-governance","capstone_control",List.of(),0.2,"Evidence retention, access control, chain-of-custody template and report review are documented and signed off."),new Event("CAP-120-05","control:detection-engineering","capstone_control",List.of("coverage_gap","retention_gap"),0.75,"Detection coverage exists for endpoint events but network and cloud telemetry retention is shorter than the capstone objective."));
 static double score(Event e){int raw=0;for(String s:e.signals())raw+=WEIGHTS.getOrDefault(s,0);return Math.min(100,raw*e.confidence());}
 public static void main(String[]args){if(args.length>0){System.err.println("No external input accepted.");System.exit(2);}
 Map<String,Integer>bands=new TreeMap<>();System.out.println("Day 120: "+TOPIC+"\nSynthetic offline control register; no live actions.\n");
 for(Event e:DATA){double n=score(e);String p=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(p,1,Integer::sum);
  System.out.printf("%s | %s | score=%.2f | %s%n",e.id(),e.entity(),n,p);System.out.println("  "+e.context());}
 System.out.println("\nPriority totals");bands.forEach((k,v)->System.out.println(k+": "+v));
 System.out.println("Controls reviewed: "+DATA.size());
 System.out.println("Reminder: assessment scores are not a certification or assurance opinion.");
 }
}