// Day 114: Kubernetes Security; Java 17 offline defensive assessment of synthetic data.
import java.util.*;
record Event(String id,String entity,String type,String time,List<String>signals,double confidence,String context){}
class Day114KubernetesSecurity{
 static final String TOPIC="Kubernetes Security";
 static final Map<String,Integer>WEIGHTS=Map.ofEntries(Map.entry("wildcard_rbac",25),Map.entry("privileged_pod",30),Map.entry("host_path_mount",20),Map.entry("root_container",18),Map.entry("no_resource_limits",8),Map.entry("no_network_policy",15),Map.entry("secret_plaintext",25),Map.entry("default_service_account",12));
 static final List<Event>DATA=List.of(new Event("K8S-114-01","prod/payments-api","deployment_manifest_review","2026-12-15T15:00:00Z",List.of("privileged_pod","root_container","no_resource_limits"),0.97,"Offline manifest review identifies privileged mode, a root user and missing resource limits."),new Event("K8S-114-02","prod/legacy-controller","rbac_review","2026-12-15T15:06:00Z",List.of("wildcard_rbac","default_service_account"),0.95,"A synthetic ClusterRole allows wildcard actions and the workload uses the default service account."),new Event("K8S-114-03","dev/report-runner","manifest_review","2026-12-15T15:12:00Z",List.of("host_path_mount","secret_plaintext","no_network_policy"),0.9,"Training manifest includes a hostPath mount, a placeholder secret literal and no namespace network policy."));
 static double score(Event e){int p=0;for(String s:e.signals())p+=WEIGHTS.getOrDefault(s,0);return Math.min(100,p*e.confidence());}
 public static void main(String[]args){if(args.length>0){System.err.println("No external input is accepted.");System.exit(2);}
 Map<String,Integer>bands=new TreeMap<>(),entities=new TreeMap<>();System.out.println("Day 114: "+TOPIC+"\nSynthetic training data only.\n");
 for(Event e:DATA){double n=score(e);String b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
 System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);System.out.println("  "+e.context());}
 System.out.println("\nPriority summary");bands.forEach((k,v)->System.out.println(k+": "+v));System.out.println("Entities assessed: "+entities.size());
 }
}