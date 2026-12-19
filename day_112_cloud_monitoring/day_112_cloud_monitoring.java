// Day 112: Cloud Monitoring; Java 17 defensive assessment of synthetic offline records.
import java.util.*;
record Event(String id,String entity,String type,double confidence,String context){}
class Day112CloudMonitoring{
 static final String TOPIC="Cloud Monitoring";
 static final Map<String,Integer> WEIGHTS=Map.ofEntries(Map.entry("unusual_region",15),Map.entry("privilege_change",25),Map.entry("access_key_created",20),Map.entry("audit_trail_disabled",30),Map.entry("failed_auth_burst",20),Map.entry("security_group_change",18),Map.entry("unusual_api_rate",18));
 static final List<Event> DATA=List.of(new Event("MON-112-01","principal:svc-backup","AssumeRole",0.82,"Synthetic cloud audit event shows a service identity outside its normal region and request profile."),new Event("MON-112-02","principal:contractor-24","PutRolePolicy",0.91,"A privilege policy change and access-key creation occur within the same exercise window."),new Event("MON-112-03","principal:unknown-test","StopAuditTrail",0.97,"Synthetic event records an attempted change to audit collection settings."),new Event("MON-112-04","principal:contractor-24","ConsoleLogin",0.8,"A synthetic authentication aggregate crosses the configured failure threshold."));
 public static void main(String[] args){if(args.length>0){System.err.println("No external input accepted.");System.exit(2);}
  Map<String,Integer> bands=new TreeMap<>(),entities=new TreeMap<>();System.out.println("Day 112: "+TOPIC+"\nSynthetic/offline data only.\n");
  for(Event e:DATA){int points=0;for(var p:WEIGHTS.entrySet())if(e.context().contains(p.getKey()))points+=p.getValue();
   double n=Math.min(100,points*e.confidence());String b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
   System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);System.out.println("  "+e.context());}
  System.out.println("\nSummary");bands.forEach((k,v)->System.out.println(k+": "+v));System.out.println("Entities: "+entities.size());
 }
}