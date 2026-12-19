// Day 117: Advanced SOC Engineering; Java 17 offline SOC analytics using synthetic observations.
import java.util.*;
record Event(String id,String entity,String type,String time,List<String>signals,double confidence,String context){}
class Day117AdvancedSocEngineering{
 static final String TOPIC="Advanced SOC Engineering";
 static final Map<String,Integer>WEIGHTS=Map.ofEntries(Map.entry("parser_failure",12),Map.entry("duplicate_event",15),Map.entry("clock_skew",10),Map.entry("missing_asset_context",12),Map.entry("cross_source_correlation",20),Map.entry("high_confidence_detection",22),Map.entry("pipeline_lag",18));
 static final List<Event>DATA=List.of(new Event("SOC-117-01","pipeline:windows-endpoint","ingestion_health","2026-12-15T18:00:00Z",List.of("parser_failure","pipeline_lag"),0.94,"Synthetic telemetry source has increased parser rejection and a delayed event backlog."),new Event("SOC-117-02","incident-correlation:INC-77","correlation","2026-12-15T18:03:00Z",List.of("cross_source_correlation","high_confidence_detection"),0.91,"A synthetic endpoint event and identity event support a single investigation hypothesis."),new Event("SOC-117-03","pipeline:cloud-audit","data_quality","2026-12-15T18:08:00Z",List.of("duplicate_event","clock_skew","missing_asset_context"),0.82,"Cloud audit records include a repeated event id, inconsistent time and incomplete asset mapping."));
 public static void main(String[]args){if(args.length>0){System.err.println("No external input is accepted.");System.exit(2);}
 Map<String,Integer>bands=new TreeMap<>(),entities=new TreeMap<>();System.out.println("Day 117: "+TOPIC+"\nSynthetic offline data; no live actions.\n");
 for(Event e:DATA){int p=0;for(String s:e.signals())p+=WEIGHTS.getOrDefault(s,0);double n=Math.min(100,p*e.confidence());String b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
 System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);System.out.println("  "+e.context());}
 System.out.println("\nPriority summary");bands.forEach((k,v)->System.out.println(k+": "+v));System.out.println("Distinct entities: "+entities.size());
 }
}