// Day 118: Purple Team Operations; Java 17 synthetic defensive exercise analyzer.
import java.util.*;
record Event(String id,String entity,String type,String time,List<String>signals,double confidence,String context){}
class Day118PurpleTeamOperations{
 static final String TOPIC="Purple Team Operations";
 static final Map<String,Integer>WEIGHTS=Map.ofEntries(Map.entry("detection_gap",30),Map.entry("telemetry_gap",20),Map.entry("control_coverage_gap",15),Map.entry("false_positive",12),Map.entry("successful_detection",0));
 static final List<Event>DATA=List.of(new Event("PUR-118-01","test:T1059.001","purple_validation","2026-12-15T19:00:00Z",List.of("successful_detection"),0.95,"Safe test record confirms expected telemetry and detection assertion. No command or payload is included."),new Event("PUR-118-02","test:T1110","purple_validation","2026-12-15T19:10:00Z",List.of("detection_gap","telemetry_gap"),0.93,"Synthetic exercise indicates expected authentication detection was absent because audit telemetry was not forwarded."),new Event("PUR-118-03","test:T1078","purple_validation","2026-12-15T19:20:00Z",List.of("false_positive","control_coverage_gap"),0.76,"A benign administrator workflow triggered a broad rule while another event family remained untested."));
 public static void main(String[]args){if(args.length>0){System.err.println("No external input accepted.");System.exit(2);}Map<String,Integer>bands=new TreeMap<>(),entities=new TreeMap<>();
 System.out.println("Day 118: "+TOPIC+"\nOffline synthetic exercise data only.\n");
 for(Event e:DATA){int raw=0;for(String s:e.signals())raw+=WEIGHTS.getOrDefault(s,0);double n=Math.min(100,raw*e.confidence());String b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
 System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);System.out.println("  "+e.context());}
 System.out.println("\nPriority summary");bands.forEach((k,v)->System.out.println(k+": "+v));System.out.println("Entities: "+entities.size());
 }
}