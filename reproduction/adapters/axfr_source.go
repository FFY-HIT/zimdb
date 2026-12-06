// Bounded streaming input-protocol bridge for the native PowerDNS AXFR importer.
// This is an experiment input feeder, never a measured authoritative-query SUT.
package main

import("bufio";"encoding/json";"flag";"fmt";"net";"os";"strings";"sync";"time";"github.com/miekg/dns")
type feeder struct{source,origin,stats,runID,sourceSHA string;soa dns.RR;mu sync.Mutex;active bool}
func(f *feeder)ServeDNS(w dns.ResponseWriter,request *dns.Msg){
    response:=new(dns.Msg);response.SetReply(request);response.Authoritative=true
    host,_,_:=net.SplitHostPort(w.RemoteAddr().String())
    if host!="127.0.0.1"||len(request.Question)!=1||!strings.EqualFold(request.Question[0].Name,f.origin){response.Rcode=dns.RcodeRefused;w.WriteMsg(response);return}
    if request.Question[0].Qtype==dns.TypeSOA{response.Answer=[]dns.RR{dns.Copy(f.soa)};w.WriteMsg(response);return}
    if request.Question[0].Qtype!=dns.TypeAXFR||w.RemoteAddr().Network()!="tcp"{response.Rcode=dns.RcodeRefused;w.WriteMsg(response);return}
    f.mu.Lock();if f.active{f.mu.Unlock();response.Rcode=dns.RcodeServerFailure;w.WriteMsg(response);return};f.active=true;f.mu.Unlock()
    defer func(){f.mu.Lock();f.active=false;f.mu.Unlock()}()
    started:=time.Now();count:=uint64(0);types:=map[uint16]uint64{};messages:=uint64(0);var transferError error;var lastRR dns.RR;protocolClosingSOA:=false
    source,err:=os.Open(f.source);if err!=nil{response.Rcode=dns.RcodeServerFailure;w.WriteMsg(response);return};defer source.Close()
    parser:=dns.NewZoneParser(bufio.NewReaderSize(source,4<<20),f.origin,f.source);parser.SetIncludeAllowed(false)
    batch:=make([]dns.RR,0,512);estimated:=12+len(f.origin)+8
    send:=func()error{if len(batch)==0{return nil};packet:=new(dns.Msg);packet.SetReply(request);packet.Authoritative=true;packet.Compress=true;packet.Answer=batch;err:=w.WriteMsg(packet);if err==nil{messages++};batch=make([]dns.RR,0,512);estimated=12+len(f.origin)+8;return err}
    for rr,ok:=parser.Next();ok;rr,ok=parser.Next(){
        length:=dns.Len(rr)
        if estimated+length>48000&&len(batch)>0{if err=send();err!=nil{transferError=err;break}}
        batch=append(batch,rr);estimated+=length;types[rr.Header().Rrtype]++;count++;lastRR=rr
        if count%8000000==0{fmt.Fprintf(os.Stderr,"AXFR source records=%d seconds=%.3f\n",count,time.Since(started).Seconds())}
    }
    if transferError==nil{transferError=parser.Err()}
    if transferError==nil&&(lastRR==nil||lastRR.Header().Rrtype!=dns.TypeSOA||count==1){
        if estimated+dns.Len(f.soa)>48000&&len(batch)>0{transferError=send()}
        if transferError==nil{batch=append(batch,dns.Copy(f.soa));protocolClosingSOA=true}
    }
    if transferError==nil{transferError=send()}
    status:="PASS";errorText:="";if transferError!=nil{status="FAILED";errorText=transferError.Error()}
    receipt:=map[string]any{"status":status,"error":errorText,"run_id":f.runID,"source_sha256_attestation":f.sourceSHA,"source":f.source,"origin":f.origin,"rr_occurrences":count,"rr_type_counts":types,"protocol_closing_SOA_added":protocolClosingSOA,"messages":messages,"seconds":time.Since(started).Seconds(),"scope":"source text parsed once and streamed as standard compressed TCP AXFR; only protocol closing SOA added if source lacks it; no record filtering, persistent index or source-derived answer catalog"}
    encoded,err:=json.MarshalIndent(receipt,"","  ");if err!=nil{panic(err)}
    if err=os.WriteFile(f.stats+".tmp",append(encoded,'\n'),0644);err!=nil{panic(err)}
    if err=os.Rename(f.stats+".tmp",f.stats);err!=nil{panic(err)};fmt.Fprintln(os.Stderr,string(encoded))
}
func main(){
    source:=flag.String("source","","complete master file");origin:=flag.String("origin","com.","zone origin");address:=flag.String("listen","127.0.0.1:25253","private input endpoint");stats:=flag.String("stats","","transfer receipt");runID:=flag.String("run-id","","fresh measured import identifier");sourceSHA:=flag.String("source-sha256","","common verified source identity");flag.Parse()
    file,err:=os.Open(*source);if err!=nil{panic(err)};parser:=dns.NewZoneParser(file,*origin,*source);rr,ok:=parser.Next();file.Close();if !ok||rr.Header().Rrtype!=dns.TypeSOA||!strings.EqualFold(rr.Header().Name,*origin){panic("input must begin with source SOA")}
    handler:=&feeder{source:*source,origin:*origin,stats:*stats,runID:*runID,sourceSHA:*sourceSHA,soa:rr}
    errors:=make(chan error,2)
    go func(){errors<-(&dns.Server{Addr:*address,Net:"udp",Handler:handler,UDPSize:1232,ReadTimeout:time.Hour,WriteTimeout:time.Hour}).ListenAndServe()}()
    go func(){errors<-(&dns.Server{Addr:*address,Net:"tcp",Handler:handler,ReadTimeout:time.Hour,WriteTimeout:time.Hour}).ListenAndServe()}()
    if err:=<-errors;err!=nil{panic(err)}
}
