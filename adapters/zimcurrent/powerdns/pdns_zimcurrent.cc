/* Record-only backend for the current ZIMDNS1 reader. No zone-text fallback. */
#include <memory>
#include <mutex>
#include <map>
#include <vector>
#include <string>
#include <algorithm>
#include <fstream>
#include "pdns/dnsbackend.hh"
#include <ldns/ldns.h>
#include "zr_bridge.h"
namespace {
std::string contentOf(ldns_rr* raw){
    std::unique_ptr<ldns_buffer,decltype(&ldns_buffer_free)> b(ldns_buffer_new(65536),ldns_buffer_free);
    for(size_t k=0;k<ldns_rr_rd_count(raw);++k){if(k)ldns_buffer_printf(b.get()," ");ldns_rdf2buffer_str(b.get(),ldns_rr_rdf(raw,k));}
    ldns_buffer_write_u8(b.get(),0);return (const char*)ldns_buffer_begin(b.get());
}
std::string orderKey(const DNSName& name,uint16_t type,const std::string& content){return name.makeLowerCase().toString()+"#"+std::to_string(type)+"#"+content;}
struct CurrentImage {
    void* handle;
    DNSName apex;
    std::vector<DNSName> ownerOrder;
    std::map<std::string,size_t> sourceOrder;
    explicit CurrentImage(const std::string& path):handle(zr_open(path.c_str())) {
        if(!handle)throw PDNSException(std::string("ZimDB open: ")+zr_error());
        apex=DNSName(zr_origin(handle));
        size_t size=0;auto* data=(unsigned char*)zr_all(handle,&size);
        if(!data)throw PDNSException(zr_error());
        std::unique_ptr<void,decltype(&zr_free)> guard(data,zr_free);
        for(size_t at=0;at<size;){
            if(size-at<4)throw PDNSException("bad index frame");
            uint32_t len=(uint32_t(data[at])<<24)|(uint32_t(data[at+1])<<16)|(uint32_t(data[at+2])<<8)|data[at+3];at+=4;
            if(len>size-at)throw PDNSException("bad index record");
            size_t pos=0;ldns_rr* rr=nullptr;
            if(ldns_wire2rr(&rr,data+at,len,&pos,LDNS_SECTION_ANSWER)!=LDNS_STATUS_OK)throw PDNSException("bad index wire");at+=len;
            char* text=ldns_rdf2str(ldns_rr_owner(rr));ownerOrder.emplace_back(text);free(text);ldns_rr_free(rr);
        }
        std::sort(ownerOrder.begin(),ownerOrder.end(),[](const auto& a,const auto& b){return a.canonCompare(b);});
        ownerOrder.erase(std::unique(ownerOrder.begin(),ownerOrder.end()),ownerOrder.end());
        std::ifstream order(path+".order",std::ios::binary);
        if(order){
            std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(order)),std::istreambuf_iterator<char>());
            size_t rank=0;
            for(size_t at=0;at<bytes.size();++rank){
                if(bytes.size()-at<4)throw PDNSException("bad source-order frame");
                uint32_t len=(uint32_t(bytes[at])<<24)|(uint32_t(bytes[at+1])<<16)|(uint32_t(bytes[at+2])<<8)|bytes[at+3];at+=4;
                if(len>bytes.size()-at)throw PDNSException("bad source-order length");
                size_t used=0;ldns_rr* rr=nullptr;
                if(ldns_wire2rr(&rr,bytes.data()+at,len,&used,LDNS_SECTION_ANSWER)!=LDNS_STATUS_OK)throw PDNSException("bad source-order RR");at+=len;
                char* owner=ldns_rdf2str(ldns_rr_owner(rr));auto key=orderKey(DNSName(owner),ldns_rr_get_type(rr),contentOf(rr));
                sourceOrder.emplace(std::move(key),rank);free(owner);ldns_rr_free(rr);
            }
        }
    }
    ~CurrentImage(){zr_close(handle);}
};
std::mutex registryMutex;
std::map<std::string,std::weak_ptr<CurrentImage>> registry;
std::shared_ptr<CurrentImage> acquire(const std::string& path){
    std::lock_guard<std::mutex> g(registryMutex);auto p=registry[path].lock();
    if(!p){p=std::make_shared<CurrentImage>(path);registry[path]=p;}return p;
}
class ZimCurrent:public DNSBackend {
    std::shared_ptr<CurrentImage> image;
    bool presigned=false;
    std::vector<DNSResourceRecord> rows;
    size_t pos=0;
    std::vector<DNSResourceRecord> exact(const DNSName& name,uint16_t type,int* stateOut=nullptr){
        int state=0;size_t size=0;
        auto* data=(unsigned char*)zr_lookup(image->handle,name.toString().c_str(),type,&state,&size);
        if(!data)throw DBException(std::string("ZimDB lookup: ")+zr_error());
        std::unique_ptr<void,decltype(&zr_free)> guard(data,zr_free);
        if(stateOut)*stateOut=state;
        std::vector<DNSResourceRecord> result;
        for(size_t at=0;at<size;){
            if(size-at<4)throw DBException("ZimDB truncated record framing");
            uint32_t n=(uint32_t(data[at])<<24)|(uint32_t(data[at+1])<<16)|(uint32_t(data[at+2])<<8)|data[at+3];at+=4;
            if(n>size-at)throw DBException("ZimDB invalid record length");
            size_t end=0;ldns_rr* raw=nullptr;
            auto status=ldns_wire2rr(&raw,data+at,n,&end,LDNS_SECTION_ANSWER);at+=n;
            std::unique_ptr<ldns_rr,decltype(&ldns_rr_free)> rr(raw,ldns_rr_free);
            if(status!=LDNS_STATUS_OK||end!=n)throw DBException("ZimDB invalid RR wire");
            std::unique_ptr<ldns_buffer,decltype(&ldns_buffer_free)> buf(ldns_buffer_new(65536),ldns_buffer_free);
            for(size_t k=0;k<ldns_rr_rd_count(raw);++k){if(k)ldns_buffer_printf(buf.get()," ");ldns_rdf2buffer_str(buf.get(),ldns_rr_rdf(raw,k));}
            ldns_buffer_write_u8(buf.get(),0);
            DNSResourceRecord r;r.qname=name;r.qtype=QType(uint16_t(ldns_rr_get_type(raw)));
            r.ttl=ldns_rr_ttl(raw);r.content=(const char*)ldns_buffer_begin(buf.get());r.domain_id=1;r.auth=true;
            result.push_back(std::move(r));
        }
        if(!image->sourceOrder.empty())std::stable_sort(result.begin(),result.end(),[&](const auto& a,const auto& b){
            if(a.qtype.getCode()!=b.qtype.getCode())return a.qtype.getCode()<b.qtype.getCode();
            auto rank=[&](const auto& row){auto it=image->sourceOrder.find(orderKey(row.qname,row.qtype.getCode(),row.content));return it==image->sourceOrder.end()?SIZE_MAX:it->second;};
            return rank(a)<rank(b);
        });
        return result;
    }
public:
    explicit ZimCurrent(const std::string& suffix){setArgPrefix("zimcurrent"+suffix);image=acquire(getArg("image"));presigned=getArg("presigned")=="yes";}
    // Like LMDB, expose the auth metadata interpretation used even for unsigned
    // DS queries. Empty default keys/metadata mean this zone is not signed.
    unsigned int getCapabilities()override{return CAP_DNSSEC;}
    void lookup(const QType& type,const DNSName& name,domainid_t zone,DNSPacket*)override{
        rows.clear();pos=0;
        if((zone!=UnknownDomainID&&zone!=1)||!name.isPartOf(image->apex))return;
        int state=0;rows=exact(name,type.getCode(),&state);
        // zone-load (without rectify) stores explicit owners only in LMDB.
        // Exposing implicit ENT rows here changes wildcard negative answers.
        // Match the declared native import operation: pdnsutil zone load leaves
        // DNSResourceRecord::auth at its default true; it does not rectify.
        // Signed/rectified native zones require a separate metadata contract.
    }
    bool get(DNSResourceRecord& out)override{if(pos==rows.size())return false;out=rows[pos++];return true;}
    bool getDomainMetadata(const ZoneName& zone,const std::string& kind,std::vector<std::string>& meta)override{
        if(zone!=ZoneName(image->apex))return false;
        if(kind=="PRESIGNED"&&presigned){meta.push_back("1");return true;}
        return false;
    }
    bool getAllDomainMetadata(const ZoneName& zone,std::map<std::string,std::vector<std::string>>& meta)override{
        if(zone!=ZoneName(image->apex))return false;
        if(presigned)meta["PRESIGNED"]={"1"};
        return true;
    }
    bool getBeforeAndAfterNames(domainid_t id,const ZoneName& zone,const DNSName& name,DNSName& before,DNSName& after)override{
        if(id!=1||zone!=ZoneName(image->apex)||image->ownerOrder.empty())return false;
        const auto& v=image->ownerOrder;
        auto it=std::upper_bound(v.begin(),v.end(),name,[](const auto& a,const auto& b){return a.canonCompare(b);});
        after=it==v.end()?v.front():*it;
        before=it==v.begin()?v.back():*(it-1);
        return true;
    }
    bool list(const ZoneName&,domainid_t,bool=false)override{return false;}
    bool getSOA(const ZoneName& zone,domainid_t id,SOAData& out)override{
        if(zone.hasVariant()||zone!=ZoneName(image->apex)||(id!=UnknownDomainID&&id!=1))return false;
        auto r=exact(image->apex,6);if(r.empty())return false;
        fillSOAData(r.front().content,out);out.zonename=zone;out.ttl=r.front().ttl;out.domain_id=1;out.db=this;return true;
    }
    bool getDomainInfo(const ZoneName& zone,DomainInfo& info,bool serial=true)override{
        if(zone!=ZoneName(image->apex))return false;
        info.zone=zone;info.id=1;info.kind=DomainInfo::Native;info.backend=this;
        if(serial){SOAData s;if(!getSOA(zone,1,s))return false;info.serial=s.serial;}return true;
    }
    void getAllDomains(std::vector<DomainInfo>* domains,bool serial,bool=false)override{
        DomainInfo info;if(getDomainInfo(ZoneName(image->apex),info,serial))domains->push_back(std::move(info));
    }
};
class Factory:public BackendFactory {
public:
    Factory():BackendFactory("zimcurrent"){}
    void declareArguments(const std::string& suffix="")override{declare(suffix,"image","Current ZIMDNS1 image","");declare(suffix,"presigned","Serve stored DNSSEC signatures (same metadata as native PRESIGNED)","no");}
    DNSBackend* make(const std::string& suffix="")override{return new ZimCurrent(suffix);}
};
struct Loader{Loader(){BackendMakers().report(std::make_unique<Factory>());}} loader;
}
