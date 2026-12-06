// Read-only ZimDB driver; stock DNSrocks query processing is not altered.
package db

/*
#cgo CFLAGS: -I${SRCDIR}
#cgo LDFLAGS: -lzimcurrent
#include <stdlib.h>
#include "zr_bridge.h"
*/
import "C"
import (
    "encoding/binary"
    "fmt"
    "io"
    "net"
    "os"
    "sort"
    "strings"
    "unsafe"
    "github.com/miekg/dns"
)
type zimCurrentContext struct{}
func(c *zimCurrentContext) Reset(){}
type zimCurrentDriver struct{handle unsafe.Pointer;order map[string]int;multiplicity map[string]int}
func openZimCurrent(path string)(DBI,error){
    p:=C.CString(path);defer C.free(unsafe.Pointer(p));h:=C.zr_open(p)
    if h==nil{return nil,fmt.Errorf("ZimDB: %s",C.GoString(C.zr_error()))}
    order:=map[string]int{}
    multiplicity:=map[string]int{}
    raw,err:=os.ReadFile(path+".order")
    if err!=nil&&!os.IsNotExist(err){C.zr_close(h);return nil,err}
    for at,rank:=0,0;at<len(raw);rank++{
        if len(raw)-at<4{C.zr_close(h);return nil,fmt.Errorf("bad source-order framing")}
        n:=int(binary.BigEndian.Uint32(raw[at:at+4]));at+=4
        if n>len(raw)-at{C.zr_close(h);return nil,fmt.Errorf("bad source-order length")}
        key:=string(raw[at:at+n]);if _,ok:=order[key];!ok{order[key]=rank};multiplicity[key]++;at+=n
    }
    return &zimCurrentDriver{h,order,multiplicity},nil
}
func(z *zimCurrentDriver) NewContext()Context{return &zimCurrentContext{}}
func(z *zimCurrentDriver) FreeContext(c Context){c.Reset()}
func(z *zimCurrentDriver) Close()error{C.zr_close(z.handle);return nil}
func(z *zimCurrentDriver) Reload(p string)(DBI,error){return openZimCurrent(p)}
func(z *zimCurrentDriver) GetStats()map[string]int64{return map[string]int64{}}
func(z *zimCurrentDriver) ClosestKeyFinder()ClosestKeyFinder{return nil}
func(z *zimCurrentDriver) FindMap(k,t []byte,c Context)([]byte,error){return nil,nil}
func(z *zimCurrentDriver) GetLocationByMap(n *net.IPNet,id []byte,c Context)([]byte,uint8,error){return nil,0,nil}
func(z *zimCurrentDriver) Find(k []byte,c Context)([]byte,error){
    var out []byte
    e:=z.ForEach(k,func(v []byte)error{if out==nil{out=append([]byte(nil),v...)};return nil},c)
    if e!=nil{return nil,e};if out==nil{return nil,io.EOF};return out,nil
}
func(z *zimCurrentDriver) ForEach(key []byte,callback func([]byte)error,c Context)error{
    if len(key)<3||key[0]!=0||key[1]!=0{return nil}
    name,end,e:=dns.UnpackDomainName(key,2);if e!=nil||end!=len(key){return fmt.Errorf("invalid ZimDB query key")}
    type orderedRow struct{value []byte;rank int}
    var pending []orderedRow
    for _,wild:=range []bool{false,true}{
        // The native KV lookup can miss an oversized synthetic wildcard key;
        // it must not turn a legal 254/255-octet original name into SERVFAIL.
        if wild && len(key)-2+2>255{continue}
        owner:=strings.ToLower(name);if wild{owner="*."+owner;if owner=="*.."{owner="*."}}
        // Native DNSrocks stores wildcard rows under the suffix key with a '*'
        // value tag, not under a literal '*.' owner key. Preserve that API.
        if !wild && strings.HasPrefix(owner,"*."){continue}
        s:=C.CString(owner);var state C.int;var n C.size_t
        p:=C.zr_lookup(z.handle,s,0,&state,&n);C.free(unsafe.Pointer(s))
        if p==nil{return fmt.Errorf("ZimDB query: %s",C.GoString(C.zr_error()))}
        bytes:=C.GoBytes(p,C.int(n));C.zr_free(p)
        for at:=0;at<len(bytes);{
            if len(bytes)-at<4{return fmt.Errorf("short ZimDB frame")}
            length:=int(binary.BigEndian.Uint32(bytes[at:at+4]));at+=4
            if length>len(bytes)-at{return fmt.Errorf("invalid ZimDB frame length")}
            wire:=bytes[at:at+length];at+=length
            _,off,err:=dns.UnpackDomainName(wire,0);if err!=nil||len(wire)<off+10{return fmt.Errorf("invalid ZimDB RR")}
            typ:=binary.BigEndian.Uint16(wire[off:off+2]);ttl:=binary.BigEndian.Uint32(wire[off+4:off+8]);rdlen:=int(binary.BigEndian.Uint16(wire[off+8:off+10]))
            if len(wire)!=off+10+rdlen{return fmt.Errorf("ZimDB RDATA length")}
            row:=make([]byte,15);binary.BigEndian.PutUint16(row,typ);row[2]='=';if wild{row[2]='*'};binary.BigEndian.PutUint32(row[3:7],ttl)
            if typ==dns.TypeA||typ==dns.TypeAAAA{row=binary.BigEndian.AppendUint32(row,1)}
            row=append(row,wire[off+10:]...)
            rank,ok:=z.order[string(wire)];if !ok{rank=int(^uint(0)>>1)}
            count:=z.multiplicity[string(wire)];if count==0{count=1}
            // The compressed RRsets are sets, while the native-v1 loader can
            // retain duplicates. Reproduce its bag/weight semantics explicitly.
            for i:=0;i<count;i++{pending=append(pending,orderedRow{row,rank})}
        }
    }
    if len(z.order)>0{sort.SliceStable(pending,func(i,j int)bool{return pending[i].rank<pending[j].rank})}
    for _,row:=range pending{if err:=callback(row.value);err!=nil{return err}}
    return nil
}
