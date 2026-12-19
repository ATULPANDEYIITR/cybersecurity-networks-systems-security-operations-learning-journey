// Day 113: Container Security; Java 17 defensive assessment of synthetic offline records.
import java.util.*;
record Event(String id,String entity,String type,double confidence,String context){}
class Day113ContainerSecurity{
 static final String TOPIC="Container Security";
 static final Map<String,Integer> WEIGHTS=Map.ofEntries(Map.entry("latest_tag",8),Map.entry("privileged_container",30),Map.entry("root_user",18),Map.entry("untrusted_registry",20),Map.entry("no_healthcheck",5),Map.entry("secret_in_layer",30),Map.entry("excessive_capabilities",25),Map.entry("outdated_base_image",12));
 static final List<Event> DATA=List.of(new Event("IMG-113-01","registry.example.invalid/payments-api:latest","image_posture",0.94,"Synthetic image metadata uses a mutable tag, defaults to root and references an outdated base-image family."),new Event("IMG-113-02","registry.example.invalid/worker:v2.4","runtime_posture",0.96,"A synthetic runtime profile requests privileged mode and capabilities outside the approved allowlist."),new Event("IMG-113-03","public-registry.invalid/demo:1.0","build_review",0.88,"Mock scanner metadata reports an unapproved source and a possible credential string in a historical layer."));
 public static void main(String[] args){if(args.length>0){System.err.println("No external input accepted.");System.exit(2);}
  Map<String,Integer> bands=new TreeMap<>(),entities=new TreeMap<>();System.out.println("Day 113: "+TOPIC+"\nSynthetic/offline data only.\n");
  for(Event e:DATA){int points=0;for(var p:WEIGHTS.entrySet())if(e.context().contains(p.getKey()))points+=p.getValue();
   double n=Math.min(100,points*e.confidence());String b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
   System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);System.out.println("  "+e.context());}
  System.out.println("\nSummary");bands.forEach((k,v)->System.out.println(k+": "+v));System.out.println("Entities: "+entities.size());
 }
}