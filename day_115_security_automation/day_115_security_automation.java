// Day 115: Security Automation; Java 17 offline defensive assessment of synthetic data.
import java.util.*;
record Event(String id,String entity,String type,String time,List<String>signals,double confidence,String context){}
class Day115SecurityAutomation{
 static final String TOPIC="Security Automation";
 static final Map<String,Integer>WEIGHTS=Map.ofEntries(Map.entry("malformed_ioc",15),Map.entry("duplicate_indicator",8),Map.entry("high_confidence_feed_match",25),Map.entry("conflicting_enrichment",10),Map.entry("missing_provenance",12),Map.entry("malicious_domain_indicator",20));
 static final List<Event>DATA=List.of(new Event("IOC-115-01","indicator:203.0.113.77","ioc_ingest","2026-12-15T16:00:00Z",List.of("high_confidence_feed_match"),0.91,"Reserved documentation IP from a mock feed; never connect to it. Used only to test parsing and enrichment."),new Event("IOC-115-02","indicator:updates.example.invalid","ioc_ingest","2026-12-15T16:02:00Z",List.of("malicious_domain_indicator","conflicting_enrichment"),0.84,"Reserved example domain has conflicting synthetic classifications across two mock feeds."),new Event("IOC-115-03","indicator:sha256:dddd","ioc_ingest","2026-12-15T16:03:00Z",List.of("malformed_ioc","missing_provenance"),0.4,"The supplied digest is too short and has no source provenance; quarantine it from enrichment."),new Event("IOC-115-04","indicator:203.0.113.77","ioc_ingest","2026-12-15T16:04:00Z",List.of("duplicate_indicator"),0.7,"Duplicate ingestion should not create a second downstream alert."));
 static double score(Event e){int p=0;for(String s:e.signals())p+=WEIGHTS.getOrDefault(s,0);return Math.min(100,p*e.confidence());}
 public static void main(String[]args){if(args.length>0){System.err.println("No external input is accepted.");System.exit(2);}
 Map<String,Integer>bands=new TreeMap<>(),entities=new TreeMap<>();System.out.println("Day 115: "+TOPIC+"\nSynthetic training data only.\n");
 for(Event e:DATA){double n=score(e);String b=n>=70?"HIGH":n>=40?"MEDIUM":"LOW";bands.merge(b,1,Integer::sum);entities.merge(e.entity(),1,Integer::sum);
 System.out.printf("%s | %s | %s | %.2f | %s%n",e.id(),e.entity(),e.type(),n,b);System.out.println("  "+e.context());}
 System.out.println("\nPriority summary");bands.forEach((k,v)->System.out.println(k+": "+v));System.out.println("Entities assessed: "+entities.size());
 }
}