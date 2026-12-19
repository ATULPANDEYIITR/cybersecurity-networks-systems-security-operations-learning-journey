// Day 111: Cloud Security Fundamentals. Java 17 offline defensive scoring; synthetic records only.
import java.util.*;
record Event(String id,String entity,String type,String time,List<String> signals,double confidence,String context){}
class Day111CloudSecurityFundamentals{
 static final String TOPIC="Cloud Security Fundamentals";
 static final Map<String,Integer> WEIGHTS=Map.ofEntries( Map.entry("public_storage",30),
 Map.entry("broad_admin_role",25),
 Map.entry("audit_logging_disabled",30),
 Map.entry("unencrypted_storage",15),
 Map.entry("unrestricted_ingress",20),
 Map.entry("stale_credential",18),
 Map.entry("mfa_missing",20));
 static final List<Event> DATA=List.of( new Event("CLD-111-01","storage-finance-archive","cloud_asset_review","2026-12-15T12:00:00Z",List.of("public_storage","unencrypted_storage"),0.98,"Synthetic object-storage inventory shows public-read configuration and no encryption flag."),
 new Event("CLD-111-02","role-automation-admin","iam_policy_review","2026-12-15T12:10:00Z",List.of("broad_admin_role","mfa_missing"),0.90,"Automation identity has wildcard administrative scope and no MFA exemption review."),
 new Event("CLD-111-03","vnet-shared-services","network_configuration_review","2026-12-15T12:16:00Z",List.of("unrestricted_ingress","audit_logging_disabled"),0.87,"An ingress rule is broader than the approved baseline and flow logging is disabled."));
 static double score(Event e){int n=0;for(String s:e.signals())n+=WEIGHTS.getOrDefault(s,0);return Math.min(100,n*e.confidence());}
 static String band(double n){return n>=70?"HIGH":n>=40?"MEDIUM":"LOW";}
 public static void main(String[] args){
  if(args.length>0){System.err.println("No command-line input is accepted.");System.exit(2);}
  Map<String,Integer> counts=new TreeMap<>(),entities=new TreeMap<>();
  System.out.println("Day 111: "+TOPIC+"\nSynthetic offline dataset; no live actions.\n");
  for(Event e:DATA){double n=score(e);String b=band(n);counts.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
   System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);
   System.out.println("  "+e.context());
  }
  System.out.println("\nSummary");counts.forEach((k,v)->System.out.println(k+": "+v));
  System.out.println("Distinct entities: "+entities.size());
  System.out.println("Scores prioritize review and are not conclusive verdicts.");
 }
}