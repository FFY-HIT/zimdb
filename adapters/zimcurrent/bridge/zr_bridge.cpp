#define main zr_embedded_cli_main
#include "../../../experiments/queryable_zone/native_zone.cpp"
#undef main
#include "zr_bridge.h"
#include <set>

namespace {
thread_local std::string zr_last_error;
struct ReaderBridge {
    Image image;
    std::string apex;
    std::mutex mutex;
    explicit ReaderBridge(const char *path):image(path),apex(name_text(image.origin())) {}
};
void append_wire(std::string& out, const Record& r, ReaderBridge& b) {
    auto w=record_wire(r,b.image.origin(),nullptr,b.image.header().flags);
    uint32_t n=w.size();
    for(int s=24;s>=0;s-=8) out.push_back(static_cast<char>(n>>s));
    out+=w;
}
void* own(const std::string& data,size_t* size) {
    *size=data.size(); void* p=std::malloc(std::max<size_t>(1,data.size()));
    if(!p) throw std::bad_alloc();
    if(!data.empty()) std::memcpy(p,data.data(),data.size());
    return p;
}
void access_log(const char* op,const std::string& name,size_t n) {
    const char* path=std::getenv("ZIMDB_ACCESS_LOG");
    if(!path||!*path) return;
    std::ofstream out(path,std::ios::app);
    out<<"{\"pid\":"<<getpid()<<",\"op\":"<<json_string(op)
       <<",\"name\":"<<json_string(name)<<",\"bytes\":"<<n<<"}\n";
}
}
extern "C" void* zr_open(const char* path) {
    try {auto* p=new ReaderBridge(path);access_log("open-image",path,0);return p;}
    catch(const std::exception& e){zr_last_error=e.what();return nullptr;}
}
extern "C" void zr_close(void* p){delete static_cast<ReaderBridge*>(p);}
extern "C" const char* zr_error(){return zr_last_error.c_str();}
extern "C" const char* zr_origin(void* p){return static_cast<ReaderBridge*>(p)->apex.c_str();}
extern "C" void zr_free(void* p){std::free(p);}
extern "C" void* zr_lookup(void* p,const char* owner,uint16_t type,int* state,size_t* size){
    *state=-1;*size=0;
    try {
        auto& b=*static_cast<ReaderBridge*>(p);std::lock_guard<std::mutex> g(b.mutex);
        auto wire=name_wire(owner);
        bool inside=false;
        for(auto n=wire;;n=parent_name(n)) {if(n==b.image.origin()){inside=true;break;}if(n==std::string(1,'\0'))break;}
        std::string out;
        if(!inside){*state=0;return own(out,size);}
        auto key=make_key(wire,b.image.origin(),b.image.header().flags);
        auto st=b.image.name_state(key);*state=st=="explicit"?1:st=="ent"?2:0;
        for(const auto& r:b.image.get_rrset(key,type==255?0:type))append_wire(out,r,b);
        access_log("lookup-image",owner,out.size());return own(out,size);
    }catch(const std::exception& e){zr_last_error=e.what();return nullptr;}
}
extern "C" void* zr_all(void* p,size_t* size){
    *size=0;
    try {auto& b=*static_cast<ReaderBridge*>(p);std::lock_guard<std::mutex> g(b.mutex);
        std::string out;b.image.each([&](const Record& r){append_wire(out,r,b);});
        access_log("scan-image",b.apex,out.size());return own(out,size);
    }catch(const std::exception& e){zr_last_error=e.what();return nullptr;}
}
