// Day 119: Enterprise Security Simulation; Java 17 synthetic defensive exercise analyzer.
import java.util.*;
record Event(String id,String entity,String type,String time,List<String>signals,double confidence,String context){}
class Day119EnterpriseSecuritySimulation{
 static final String TOPIC="Enterprise Security Simulation";
 static final Map<String,Integer>WEIGHTS=Map.ofEntries(Map.entry("suspicious_auth_chain",20),Map.entry("endpoint_execution",20),Map.entry("lateral_movement_indicator",25),Map.entry("data_access_anomaly",20),Map.entry("exfiltration_indicator",25),Map.entry("confirmed_user_report",12));
 static final List<Event>DATA=List.of(new Event("SIM-119-01","incident:ENT-9001","identity_alert","2026-12-15T20:00:00Z",List.of("suspicious_auth_chain","confirmed_user_report"),0.88,"Tabletop inject: service owner reports an unexpected authentication prompt and identity telemetry shows a rare sign-in sequence."),new Event("SIM-119-02","incident:ENT-9001","endpoint_alert","2026-12-15T20:08:00Z",List.of("endpoint_execution","lateral_movement_indicator"),0.91,"Tabletop inject: synthetic EDR events link an unfamiliar process alert to a second managed host; no operational attack steps are provided."),new Event("SIM-119-03","incident:ENT-9001","data_access_alert","2026-12-15T20:16:00Z",List.of("data_access_anomaly","exfiltration_indicator"),0.83,"Tabletop inject: data-access volume and destination metadata require validation before declaring data exfiltration."));
 public static void main(String[]args){if(args.length>0){System.err.println("No external input accepted.");System.exit(2);}Map<String,Integer>bands=new TreeMap<>(),entities=new TreeMap<>();
 System.out.println("Day 119: "+TOPIC+"\nOffline synthetic exercise data only.\n");
 for(Event e:DATA){int raw=0;for(String s:e.signals())raw+=WEIGHTS.getOrDefault(s,0);double n=Math.min(100,raw*e.confidence());String b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
 System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);System.out.println("  "+e.context());}
 System.out.println("\nPriority summary");bands.forEach((k,v)->System.out.println(k+": "+v));System.out.println("Entities: "+entities.size());
 }
}