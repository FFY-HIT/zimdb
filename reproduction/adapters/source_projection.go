// Independent source-only projection for official presigned PowerDNS semantics.
// Fixed full COM snapshot has complete one-line NAME TTL IN TYPE records.
package main
import("bufio";"bytes";"crypto/sha256";"encoding/binary";"encoding/hex";"encoding/json";"flag";"fmt";"io";"math/bits";"os";"reflect";"strconv";"strings";"time";"github.com/miekg/dns")
type accumulator struct{Records uint64 `json:"records"`;WireBytes uint64 `json:"wire_bytes"`;Types map[uint16]uint64 `json:"type_counts"`;First,Second [4]uint64}
func must(e error){if e!=nil{panic(e)}}
func add(sum *[4]uint64,digest [32]byte){var carry uint64;for i:=0;i<4;i++{sum[i],carry=bits.Add64(sum[i],binary.LittleEndian.Uint64(digest[i*8:i*8+8]),carry)}}
func encode(sum [4]uint64)string{var b [32]byte;for i:=range sum{binary.LittleEndian.PutUint64(b[i*8:i*8+8],sum[i])};return hex.EncodeToString(b[:])}
func(a *accumulator)consume(w []byte,t uint16){a.Records++;a.WireBytes+=uint64(len(w));a.Types[t]++;add(&a.First,sha256.Sum256(w));domain:=make([]byte,len(w)+1);domain[0]=1;copy(domain[1:],w);add(&a.Second,sha256.Sum256(domain))}
func(a *accumulator)result()map[string]any{return map[string]any{"records":a.Records,"wire_bytes":a.WireBytes,"type_counts":a.Types,"sha256_sum_mod_2_256_le":encode(a.First),"sha256_domain1_sum_mod_2_256_le":encode(a.Second)}}
func canonicalNames(v reflect.Value){if v.Kind()==reflect.Ptr{v=v.Elem()};if v.Kind()!=reflect.Struct{return};typ:=v.Type();for i:=0;i<v.NumField();i++{f:=v.Field(i);tag:=typ.Field(i).Tag.Get("dns");if f.Kind()==reflect.String&&f.CanSet()&&(tag=="domain-name"||tag=="cdomain-name"){f.SetString(dns.CanonicalName(f.String()))};if f.Kind()==reflect.Struct{canonicalNames(f)}}}
func header(line []byte)([][]byte,error){fields:=make([][]byte,0,4);for p:=0;p<len(line)&&len(fields)<4;{for p<len(line)&&line[p]<=32{p++};begin:=p;for p<len(line)&&line[p]>32{p++};if p>begin{fields=append(fields,line[begin:p])}};if len(fields)!=4||!bytes.EqualFold(fields[2],[]byte("IN"))||fields[0][len(fields[0])-1]!='.'{return nil,fmt.Errorf("source is not the qualified fixed one-line syntax")};if _,e:=strconv.ParseUint(string(fields[1]),10,32);e!=nil{return nil,e};return fields,nil}
func main(){path:=flag.String("source","","complete independently qualified source");flag.Parse();start:=time.Now();file,e:=os.Open(*path);must(e);defer file.Close();hash:=sha256.New();scan:=bufio.NewScanner(bufio.NewReaderSize(io.TeeReader(file,hash),4<<20));scan.Buffer(make([]byte,256<<10),256<<10)
 removed:=accumulator{Types:map[uint16]uint64{}};counts:=map[uint16]uint64{};params:=map[string]uint64{};var rows uint64;var firstSOA []byte
 for scan.Scan(){line:=scan.Bytes();if len(bytes.TrimSpace(line))==0{continue};f,e:=header(line);must(e);typ,ok:=dns.StringToType[strings.ToUpper(string(f[3]))];if !ok{n,e:=strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(string(f[3])),"TYPE"),10,16);must(e);typ=uint16(n)};counts[typ]++;rows++
  if typ!=dns.TypeNSEC3&&typ!=dns.TypeNSEC3PARAM&&typ!=dns.TypeSOA{continue}
  rr,e:=dns.NewRR(string(line));must(e);rr.Header().Name=dns.CanonicalName(rr.Header().Name);canonicalNames(reflect.ValueOf(rr));b:=make([]byte,dns.Len(rr)+8);end,e:=dns.PackRR(rr,b,0,nil,false);must(e);wire:=b[:end]
  if typ==dns.TypeSOA{if firstSOA==nil{firstSOA=append([]byte{},wire...);continue};if !bytes.Equal(firstSOA,wire){panic("source SOA duplicate changed")}}
  removed.consume(wire,typ)
  if r,ok:=rr.(*dns.NSEC3);ok{salt:=strings.ToLower(r.Salt);if salt==""{salt="-"};params[fmt.Sprintf("%d %d %d %s",r.Hash,r.Flags,r.Iterations,salt)]++}
 }
 must(scan.Err());if firstSOA==nil{panic("source SOA missing")};must(json.NewEncoder(os.Stdout).Encode(map[string]any{"status":"PASS_SOURCE_ONLY_PROJECTION_SCAN","source_sha256":hex.EncodeToString(hash.Sum(nil)),"source_records":rows,"source_type_counts":counts,"removed_fingerprint":removed.result(),"first_SOA_wire_hex":hex.EncodeToString(firstSOA),"raw_NSEC3_parameter_counts":params,"seconds":time.Since(start).Seconds(),"scope":"all source line headers/counts/SHA checked; full independent RR parsing and dual fingerprint only for NSEC3, NSEC3PARAM and duplicated closing SOA removed by declared native production projection"}))
}
