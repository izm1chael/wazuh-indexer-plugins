// SPDX-License-Identifier: AGPL-3.0-or-later
package com.wazuh.wade;
import java.time.*;
import java.util.*;
import static com.wazuh.wade.WindowService.*;
import static com.wazuh.wade.TemporalAdmission.*;

public final class TemporalAdmissionTests {
    private static final Instant T=Instant.parse("2026-11-26T00:00:00Z");
    private static final Scope S=new Scope("t","cluster","AGENT","001");
    private static final String INDEX=".ds-wazuh-events-v5-access-management-000001";
    private static final Definition D=new Definition("t","auth-sequence","1",CrossWindowCorrelation.Mode.ORDERED,Duration.ofSeconds(10),4,1000,List.of(new Stage("failure",Map.of("event.kind","event","event.outcome","failure")),new Stage("success",Map.of("event.kind","event","event.outcome","success"))));
    private static int checks;
    private static Instant t(int n){return T.plusSeconds(n);}
    private static Request request(int cutoff){return new Request(S,D.policy(),T,t(10),t(cutoff));}
    private static Partition part(){return new Partition(INDEX,"uuid",S,t(-10),t(10));}
    private static Row row(String id,int occurred,int available,String outcome){return new Row(INDEX,"uuid",id,"001",t(occurred),t(available),Map.of("event.kind",List.of("event"),"event.outcome",List.of(outcome)));}
    private static void check(boolean b,String msg){if(!b)throw new AssertionError(msg);checks++;}
    private static void reject(Runnable r){try{r.run();throw new AssertionError("expected rejection");}catch(IllegalArgumentException|SecurityException e){checks++;}}
    private static final class Fixture {
        Definition approved=D;Inventory inventory=new Inventory(true,List.of(part())); List<Row> rows=new ArrayList<>();int reads;boolean complete=true;
        final TemporalAdmission admission=new TemporalAdmission(r->approved,r->inventory,(p,a,b,l)->{reads++;return new Batch(complete,rows);});
        final Map<String,Envelope> state=new HashMap<>();final Map<String,Pending> outputs=new HashMap<>();
        final Store store=new Store(){public Envelope load(String k){return state.get(k);}public boolean compareAndSet(String k,Envelope a,Envelope b){if(!state.getOrDefault(k,Envelope.initial(k)).equals(a))return false;state.put(k,b);return true;}};
        final WindowService service=new WindowService((a,r,p)->{if(!"service".equals(a))throw new SecurityException();},admission,admission,store,(r,p)->outputs.putIfAbsent(p.publication().id(),p),Clock.fixed(t(30),ZoneOffset.UTC));
    }
    public static void main(String[] args){
        // Input, decision and observed publication are independent assertions.
        // Fixed source references are SHA-256 of length-prefixed source domain, UUID and document ID.
        String failureRef="dea074af7fb77d8f33e7e6ce87f19ca34c7b6de94aac43f309150cd35bfb4276";
        String successRef="fed7fe1281f18d167acbff1e18e16e62c6c729ad57402f96d20e64c49bd72019";
        Fixture f=new Fixture();f.rows.add(row("a",-2,-1,"failure"));f.rows.add(row("b",2,11,"success"));
        String key=request(10).windowKey();
        var early=f.admission.read(request(10));
        check(early.complete()&&early.events().equals(List.of(new CrossWindowCorrelation.Event(S.canonical(),failureRef,t(-2),t(-1),Set.of("failure")))),"input: only available failure admitted");
        check(f.service.execute("service",request(10))==Status.NO_CHANGE,"decision: causal negative");
        var negative=f.state.get(key);
        check(negative.state().last().outcome()==FindingReconciliation.Outcome.NO_MATCH,"decision: persisted NO_MATCH");
        check(negative.pending()==null&&f.outputs.isEmpty(),"observed: no finding before success available");
        var late=f.admission.read(request(11));
        check(late.complete()&&late.events().equals(List.of(
            new CrossWindowCorrelation.Event(S.canonical(),failureRef,t(-2),t(-1),Set.of("failure")),
            new CrossWindowCorrelation.Event(S.canonical(),successRef,t(2),t(11),Set.of("success")))),"input: exact late ordered witness");
        check(f.service.execute("service",request(11))==Status.STAGED,"decision: actual selected cross-window detection");
        var staged=f.state.get(key);
        check(staged.state().last().outcome()==FindingReconciliation.Outcome.MATCH&&staged.state().status()==FindingReconciliation.Status.ACTIVE,"decision: persisted MATCH");
        check(staged.pending()!=null&&f.outputs.isEmpty(),"observed: outbox staged, not yet published");
        check(f.service.execute("service",request(12))==Status.RECOVERED&&f.outputs.size()==1,"observed: exactly one publication delivered");
        var observed=f.outputs.values().iterator().next();
        check(observed.equals(staged.pending())&&f.state.get(key).pending()==null,"observed: exact staged payload delivered and acknowledged");
        check(observed.sources().equals(List.of(failureRef,successRef)),"observed: exact ordered source references");
        var publication=observed.publication();
        check(publication.action()==FindingReconciliation.Action.CREATE&&publication.windowKey().equals(key)&&publication.revision()==2&&publication.asOf().equals(t(11)),"observed: creation action, window, revision and evaluation cutoff");
        check(publication.findingId().equals(key)&&publication.evidenceDigest().equals(staged.state().last().evidenceDigest())&&publication.receipt().equals(staged.state().last().receipt()),"observed: identity and evidence bound to decision");
        check(f.service.execute("service",request(11))==Status.NO_CHANGE&&f.outputs.size()==1,"observed: same-cutoff replay produces no duplicate");
        Fixture replay=new Fixture();replay.rows.addAll(f.rows);Collections.reverse(replay.rows);
        check(replay.service.execute("service",request(10))==Status.NO_CHANGE&&replay.service.execute("service",request(11))==Status.STAGED&&replay.service.execute("service",request(12))==Status.RECOVERED,"replay: reversed acquisition order");
        check(replay.outputs.equals(f.outputs),"replay: identical published payload and ID");
        Fixture wrongOrder=new Fixture();wrongOrder.rows.add(row("a",3,3,"failure"));wrongOrder.rows.add(row("b",2,2,"success"));
        check(wrongOrder.service.execute("service",request(10))==Status.NO_CHANGE&&wrongOrder.state.get(key).state().last().outcome()==FindingReconciliation.Outcome.NO_MATCH&&wrongOrder.outputs.isEmpty()&&wrongOrder.state.get(key).pending()==null,"negative: reversed event chronology cannot publish");
        Fixture outsideSpan=new Fixture();outsideSpan.rows.add(row("a",-9,-9,"failure"));outsideSpan.rows.add(row("b",2,2,"success"));
        check(outsideSpan.service.execute("service",request(10))==Status.NO_CHANGE&&outsideSpan.state.get(key).state().last().outcome()==FindingReconciliation.Outcome.NO_MATCH&&outsideSpan.outputs.isEmpty()&&outsideSpan.state.get(key).pending()==null,"negative: sequence exceeds correlation span");
        Fixture duplicate=new Fixture();duplicate.rows.addAll(f.rows);duplicate.rows.add(f.rows.get(0));
        check(duplicate.service.execute("service",request(11))==Status.WITHHELD&&duplicate.state.isEmpty()&&duplicate.outputs.isEmpty(),"unknown: duplicate source cannot advance decision or publish");
        Fixture foreign=new Fixture();foreign.rows.add(f.rows.get(0));foreign.rows.add(new Row(INDEX,"uuid","b","002",t(2),t(2),Map.of("event.kind",List.of("event"),"event.outcome",List.of("success"))));
        check(foreign.service.execute("service",request(10))==Status.WITHHELD&&foreign.state.isEmpty()&&foreign.outputs.isEmpty(),"unknown: foreign agent cannot advance decision or publish");
        f.approved=null;int before=f.reads;reject(()->f.service.execute("service",request(13)));check(f.reads==before,"no source on unapproved revision");
        f.approved=new Definition("t","auth-sequence","1",D.mode(),D.span(),4,1000,List.of(new Stage("failure",Map.of("event.kind","event","event.outcome","unknown")),D.stages().get(1)));
        reject(()->f.admission.read(request(13)));check(!f.approved.policy().equals(D.policy()),"selector changes digest");
        f.approved=D;f.inventory=new Inventory(false,List.of(part()));check(!f.admission.read(request(13)).complete()&&f.reads==before,"incomplete inventory no reads");
        f.inventory=new Inventory(true,List.of(part(),new Partition(INDEX+"x","uuid",S,t(-10),t(10))));check(!f.admission.read(request(13)).complete(),"duplicate UUID withheld");
        f.inventory=new Inventory(true,List.of(part()));f.complete=false;check(!f.admission.read(request(13)).complete(),"partial search withheld");f.complete=true;
        f.rows.add(new Row(INDEX,"uuid","c","002",t(3),t(4),Map.of("event.kind",List.of("event"))));check(!f.admission.read(request(13)).complete(),"foreign agent withheld");f.rows.remove(2);
        f.rows.add(new Row(INDEX,"uuid","c","001",t(3),t(4),Map.of("event.kind",List.of("event"))));check(!f.admission.read(request(13)).complete(),"missing selection unknown");f.rows.remove(2);
        f.rows.add(row("a",-2,-1,"failure"));check(!f.admission.read(request(13)).complete(),"duplicate source withheld");f.rows.remove(2);
        f.rows.addAll(List.of(row("c",3,4,"failure"),row("d",4,5,"failure"),row("e",5,6,"failure")));check(!f.admission.read(request(13)).complete(),"aggregate cap withheld");
        reject(()->new Partition("wazuh-events-v5-*","uuid",S,t(-10),t(10)));
        reject(()->new Stage("bad",Map.of("event.kind","event","arbitrary.query","x")));
        System.out.println("WADE temporal admission checks passed: "+checks);
    }
}
