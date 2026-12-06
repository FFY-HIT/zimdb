// Context-preserving owner-program IR. The final on-disk format is unchanged:
// shared programs compile to the same ordinary v3 S references. No primary page
// is compressed, decoded and re-templated before its exception records arrive.
#define ZIMDB_PARALLEL_LOAD_LIBRARY 1
#include "parallel_load.cpp"
#include <queue>
#include <deque>
#include <condition_variable>
#include <linux/falloc.h>
#include <future>
#include <array>

namespace {
Bytes rr_body(const Record&r){require(r.load_ns_id==UINT32_MAX&&r.rdata.size()<=65535,"symbolic or oversized RR cannot be materialized implicitly");Bytes b;b.reserve(10+r.rdata.size());b.push_back(r.type>>8);b.push_back(r.type&255);b.push_back(r.klass>>8);b.push_back(r.klass&255);for(int shift=24;shift>=0;shift-=8)b.push_back((r.ttl>>shift)&255);b.push_back(r.rdata.size()>>8);b.push_back(r.rdata.size()&255);b.insert(b.end(),r.rdata.begin(),r.rdata.end());return b;}
// Deterministic bounded page pipeline: compression stays partition-owned;
// physical placement is round-robin, logical index order stays canonical.
// Offset tokens are resolved only after the writer joins. sync_file_range is
// a writeback hint, never the durability/visibility barrier (final fsync is).
// Work-conserving physical placement. Each shard's FIFO/ordinal is stable;
// the logical COW index is canonical, but physical page completion order need
// not be. A slow shard therefore cannot stall ready pages from other shards.
// Hash every actual image; only record-multiset reproducibility is promised.
struct StreamPages {
    struct Channel {std::mutex mutex;std::condition_variable changed;std::deque<Bytes>ready;size_t bytes=0;bool closed=false;};
    static constexpr size_t budget=4*1024*1024;
    std::vector<std::unique_ptr<Channel>>channels;
    std::vector<std::vector<std::pair<uint64_t,uint32_t>>>offsets;
    std::atomic<bool>cancelled{false};std::atomic<uint64_t>queued{0},peak{0},epoch{0};
    std::mutex wake_mutex;std::condition_variable available;bool work_conserving;
    uint64_t written=0,hint_calls=0,empty_waits=0;bool hint_unsupported=false;
    explicit StreamPages(unsigned n,bool ready=true):offsets(n),work_conserving(ready){for(unsigned i=0;i<n;++i)channels.push_back(std::make_unique<Channel>());}
    void signal(){ {std::lock_guard<std::mutex>g(wake_mutex);++epoch;}available.notify_one(); }
    void cancel(){cancelled=true;for(auto&q:channels)q->changed.notify_all();signal();available.notify_all();}
    void push(unsigned j,Bytes bytes){auto&q=*channels[j];size_t n=bytes.size();std::unique_lock<std::mutex>g(q.mutex);q.changed.wait(g,[&]{return cancelled||q.ready.empty()||q.bytes+n<=budget;});require(!cancelled,"page pipeline cancelled");require(!q.closed,"page submitted after close");q.bytes+=n;q.ready.push_back(std::move(bytes));uint64_t value=queued.fetch_add(n)+n,old=peak.load();while(value>old&&!peak.compare_exchange_weak(old,value)){}g.unlock();q.changed.notify_one();signal();}
    void close(unsigned j){auto&q=*channels[j];{std::lock_guard<std::mutex>g(q.mutex);q.closed=true;}q.changed.notify_all();signal();}
    bool pop(unsigned j,Bytes&bytes){auto&q=*channels[j];std::unique_lock<std::mutex>g(q.mutex);q.changed.wait(g,[&]{return cancelled||!q.ready.empty()||q.closed;});require(!cancelled,"page pipeline cancelled");if(q.ready.empty())return false;bytes=std::move(q.ready.front());q.ready.pop_front();q.bytes-=bytes.size();queued.fetch_sub(bytes.size());g.unlock();q.changed.notify_one();return true;}
    bool try_pop(unsigned j,Bytes&bytes,bool&closed){auto&q=*channels[j];std::unique_lock<std::mutex>g(q.mutex);require(!cancelled,"page pipeline cancelled");closed=q.closed;if(q.ready.empty())return false;bytes=std::move(q.ready.front());q.ready.pop_front();q.bytes-=bytes.size();queued.fetch_sub(bytes.size());g.unlock();q.changed.notify_one();return true;}
    void writeback(FILE*output,uint64_t&hinted){if(hint_unsupported||written==hinted)return;syscheck(std::fflush(output)==0,"flush streamed page prefix");int rc=::sync_file_range(::fileno(output),sizeof(ImageHeader)+hinted,written-hinted,SYNC_FILE_RANGE_WRITE);if(rc<0&&(errno==ENOSYS||errno==EINVAL||errno==EOPNOTSUPP))hint_unsupported=true;else syscheck(rc==0,"schedule streamed page writeback");++hint_calls;hinted=written;}
    void emit(FILE*output,unsigned j,Bytes&bytes,uint64_t&hinted){off_t at=::ftello(output);syscheck(at>=0,"streamed page offset");require(bytes.size()<=UINT32_MAX,"streamed page bound");offsets[j].push_back({uint64_t(at),uint32_t(bytes.size())});write_all(output,bytes.data(),bytes.size());written+=bytes.size();if(written-hinted>=64*1024*1024)writeback(output,hinted);}
    void drain(FILE*output,unsigned workers){uint64_t hinted=0;Bytes bytes;
        if(work_conserving){unsigned cursor=0;
            for(;;){uint64_t seen=epoch.load();bool found=false,all_closed=true;
                for(unsigned k=0;k<channels.size();++k){unsigned j=(cursor+k)%channels.size();bool closed=false;if(try_pop(j,bytes,closed)){emit(output,j,bytes,hinted);cursor=(j+1)%channels.size();found=true;break;}if(!closed)all_closed=false;}
                if(found)continue;if(all_closed)break;++empty_waits;std::unique_lock<std::mutex>g(wake_mutex);available.wait(g,[&]{return cancelled||epoch.load()!=seen;});require(!cancelled,"page pipeline cancelled");
            }
        }else{
            for(unsigned first=0;first<channels.size();first+=workers){unsigned end=std::min<unsigned>(channels.size(),first+workers);std::vector<bool>active(end-first,true);unsigned remaining=end-first;
                while(remaining)for(unsigned j=first;j<end;++j)if(active[j-first]){if(!pop(j,bytes)){active[j-first]=false;--remaining;continue;}emit(output,j,bytes,hinted);}
            }
        }
        syscheck(std::fflush(output)==0,"flush all streamed pages");writeback(output,hinted);
    }
};

// Only immutable, task-owned IR/exception scratch is retired. The already
// decoded frame lives in memory; [0, ftello) is no longer needed by this reader.
// Amortize the offset/hole operation over 4MiB, retain file length, and never
// apply this to the original zone, final image, or any published snapshot.
struct RetiredScratch {
    std::atomic<uint64_t> bytes{0},calls{0};std::atomic<bool> unsupported{false};
    static constexpr uint64_t checkpoint=4*1024*1024;
    void advance(FILE*f,uint64_t&retired){if(unsupported)return;off_t at=::ftello(f);syscheck(at>=0,"consumed scratch position");uint64_t safe=uint64_t(at)&~uint64_t(4095);if(safe<=retired)return;
        int rc=::fallocate(::fileno(f),FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE,retired,safe-retired);
        if(rc<0&&(errno==ENOSYS||errno==EOPNOTSUPP||errno==EINVAL)){unsupported=true;return;}
        syscheck(rc==0,"retire consumed scratch extent");bytes.fetch_add(safe-retired);calls.fetch_add(1);retired=safe;
    }
};

struct MemoryPage {char*data=nullptr;size_t bytes=0;~MemoryPage(){std::free(data);}};

struct IrFrame{std::string key;Bytes bytes;};
uint64_t seed_record_boundary(int fd,uint64_t target,uint64_t size){if(target>=size)return size;int copy=::dup(fd);syscheck(copy>=0,"duplicate seed descriptor");File f(::fdopen(copy,"rb"),&std::fclose);syscheck(f!=nullptr,"fdopen seed boundary");syscheck(::fseeko(f.get(),target,SEEK_SET)==0,"seek seed boundary");std::vector<char>line(512*1024+1);if(!std::fgets(line.data(),line.size(),f.get()))return size;require(std::strchr(line.data(),'\n'),"seed RR exceeds bounded line profile");off_t end=::ftello(f.get());syscheck(end>=0,"seed boundary position");return end;}
void write_ir_frame(FILE*f,const IrFrame&frame){require(frame.key.size()<=kMaxKey&&frame.bytes.size()<=kMaxPage,"owner IR frame bound");uint8_t header[6]{uint8_t(frame.key.size()),uint8_t(frame.key.size()>>8),uint8_t(frame.bytes.size()),uint8_t(frame.bytes.size()>>8),uint8_t(frame.bytes.size()>>16),uint8_t(frame.bytes.size()>>24)};write_all(f,header,sizeof(header));write_all(f,frame.key.data(),frame.key.size());write_all(f,frame.bytes.data(),frame.bytes.size());}
bool read_ir_frame(FILE*f,IrFrame&frame){uint8_t h[6];size_t n=std::fread(h,1,6,f);if(!n){require(!std::ferror(f),"IR read error");return false;}require(n==6,"IR header truncated");size_t p=0;uint16_t key=get16(h,6,p);uint32_t size=get32(h,6,p);require(key<=kMaxKey&&size&&size<=kMaxPage,"IR frame dimensions");frame.key.resize(key);frame.bytes.resize(size);require(std::fread(frame.key.data(),1,key,f)==key&&std::fread(frame.bytes.data(),1,size,f)==size,"IR frame truncated");return true;}
uint64_t group_occurrences(const std::vector<Record>&rows){uint64_t n=0;for(const auto&r:rows){uint64_t k=r.load_ns_id==UINT32_MAX?r.multiplicity:r.load_ns_occurrences;require(k<=UINT64_MAX-n,"IR occurrence overflow");n+=k;}return n;}
uint64_t group_estimate(const std::vector<Record>&rows,uint32_t flags){uint64_t n=0;for(const auto&r:rows)n+=program_page_weight(r,flags);return n;}
bool canonical_record_less(const Record&a,const Record&b){if(a.type!=b.type)return a.type<b.type;if(a.klass!=b.klass)return a.klass<b.klass;if(a.ttl!=b.ttl)return a.ttl<b.ttl;if(a.rdata.size()!=b.rdata.size())return a.rdata.size()<b.rdata.size();return byte_less(a.rdata,b.rdata);}
// Serialize the identical canonical S identity directly from sorted borrowed
// bodies. Even a dictionary miss no longer requires Record/RDATA allocation.
void borrowed_ns_definition(Bytes&out,const std::vector<NsPoolBuilder::BodyOccurrence>&rows,const std::string&relative){
    size_t members=0;for(const auto&r:rows){require(r.body.size()>=10&&r.multiplicity,"invalid borrowed NS body");if(static_cast<uint8_t>(r.body[0])==0&&static_cast<uint8_t>(r.body[1])==2)++members;}require(members,"empty borrowed NS program");out.clear();put_varint(out,members);
    for(const auto&r:rows){const auto*h=reinterpret_cast<const uint8_t*>(r.body.data());if(h[0]||h[1]!=2)continue;std::string_view target=r.body.substr(10);require(!target.empty()&&target.size()<=255&&wire_name_length(reinterpret_cast<const uint8_t*>(target.data()),target.size())==target.size(),"invalid borrowed NS target");
        put16(out,2);put16(out,(uint16_t(h[2])<<8)|h[3]);put32(out,(uint32_t(h[4])<<24)|(uint32_t(h[5])<<16)|(uint32_t(h[6])<<8)|h[7]);put_varint(out,r.multiplicity);
        size_t selected=std::string_view::npos,encoded=0;
        if(!relative.empty())for(size_t p=0;p<target.size()&&static_cast<uint8_t>(target[p]);){size_t length=static_cast<uint8_t>(target[p]);require(length<=63&&length+1<=target.size()-p,"borrowed NS label bound");size_t prefix_bytes=p<128?1:2;
            if(relative.size()<=target.size()-p&&target.compare(p,relative.size(),relative)==0){size_t size=1+prefix_bytes+target.size()-relative.size();if(size<target.size()+1){selected=p;encoded=size;break;}}p+=length+1;}
        if(selected==std::string_view::npos){put_varint(out,target.size()+1);out.push_back('L');out.insert(out.end(),target.begin(),target.end());}
        else{put_varint(out,encoded);out.push_back('R');put_varint(out,selected);out.insert(out.end(),target.begin(),target.begin()+selected);out.insert(out.end(),target.begin()+selected+relative.size(),target.end());}
    }
}
IrFrame compile_owner_ir(const std::string&key,const std::vector<Record>&rows,NsPoolBuilder&pool,uint32_t flags,bool symbolic){
    require(!rows.empty(),"empty owner IR");uint32_t shared=0;bool pooled=false;std::string relative;
    if(symbolic){relative=owner_from_key(key,std::string(1,'\0'),flags);relative.pop_back();pooled=pool.literal_ns_group(rows,0,rows.size(),relative,shared);
        if(!pooled){std::vector<Record>ns;for(const auto&r:rows)if(r.type==2){Record t=r;t.key.clear();t.rdata=ns_target_template_relative(relative,r.rdata);verify_ns_template_relative(relative,t.rdata,r.rdata);ns.push_back(std::move(t));}pooled=!ns.empty()&&pool.intern_tagged(rr_definition(ns),shared,'S');}
    }
    IrFrame out;out.key=key;put_varint(out.bytes,pooled?uint64_t(shared)+1:0);size_t literals=0;for(const auto&r:rows)if(!pooled||r.type!=2)++literals;put_varint(out.bytes,literals);
    for(const auto&r:rows)if(!pooled||r.type!=2){auto body=rr_body(r);put_varint(out.bytes,r.multiplicity);put_varint(out.bytes,body.size());out.bytes.insert(out.bytes.end(),body.begin(),body.end());}
    require(out.bytes.size()<=kMaxPage,"owner IR payload too large");return out;
}
#ifndef ZIMDB_RULE_ALGEBRA
#define ZIMDB_RULE_ALGEBRA 0
#endif
#if ZIMDB_RULE_ALGEBRA
static std::atomic<uint64_t> rule_decode_groups{0},rule_decode_members{0};
#endif
std::vector<Record> interpret_owner_ir(const IrFrame&frame,const NsPoolBuilder&pool,const NsPoolReader&reader,uint32_t flags,bool direct){
    size_t p=0;uint64_t reference=get_varint(frame.bytes.data(),frame.bytes.size(),p),literals=get_varint(frame.bytes.data(),frame.bytes.size(),p);require(literals<=kMaxPage/8,"IR literal count bound");std::vector<Record>rows;
    if(reference){require(reference-1<=UINT32_MAX,"IR shared ID bound");uint32_t id=reference-1;const auto&stats=pool.program_statistics(id);
        if(direct){Record r;r.key=frame.key;r.type=2;r.load_ns_id=id;r.load_ns_members=stats.members;r.load_ns_occurrences=stats.occurrences;r.load_ns_estimate=pool.program_estimate(id,frame.key);rows.push_back(std::move(r));}
        else{
#if ZIMDB_RULE_ALGEBRA
++rule_decode_groups;rule_decode_members+=stats.members;
#endif
rows=reader.definition_v2(id);for(auto&r:rows){r.key=frame.key;r.rdata=ns_target_expand(frame.key,r.rdata,flags);}}
    }
    for(uint64_t i=0;i<literals;++i){uint64_t count=get_varint(frame.bytes.data(),frame.bytes.size(),p),n=get_varint(frame.bytes.data(),frame.bytes.size(),p);require(count&&n<=frame.bytes.size()-p&&n<=kMaxWire,"IR RR bounds");Record r=known_body_record(frame.key,std::string_view(reinterpret_cast<const char*>(frame.bytes.data()+p),n));r.multiplicity=count;p+=n;rows.push_back(std::move(r));}
    require(p==frame.bytes.size()&&!rows.empty(),"trailing or empty owner IR");if(!direct)std::sort(rows.begin(),rows.end(),canonical_record_less);return rows;
}
#if ZIMDB_RULE_ALGEBRA
#include "rule_algebra.inc"
#include "stable_sharing.inc"
#endif
void add_complete_owner(OutputPages&writer,std::vector<Record>rows){uint64_t estimate=group_estimate(rows,writer.flags),members=0,expanded=0;for(const auto&r:rows){members+=program_page_members(r);expanded+=40+r.key.size()+stored_rdata_size(r,writer.flags);}if(writer.group_fits(estimate,members,expanded)&&writer.group_overflows(estimate,members,expanded))writer.flush();for(auto&r:rows)writer.add(std::move(r));}
bool add_pure_owner_program(OutputPages&writer,const IrFrame&frame,NsPoolBuilder&pool,uint64_t&occurrences){
    size_t p=0;uint64_t ref=get_varint(frame.bytes.data(),frame.bytes.size(),p),literals=get_varint(frame.bytes.data(),frame.bytes.size(),p);
    if(!ref||literals)return false;require(ref-1<=UINT32_MAX&&p==frame.bytes.size(),"pure owner program bounds");uint32_t id=ref-1;const auto&s=pool.program_statistics(id);
    Record r;r.key=frame.key;r.type=2;r.load_ns_id=id;r.load_ns_members=s.members;r.load_ns_occurrences=s.occurrences;r.load_ns_estimate=pool.program_estimate(id,frame.key);
    auto weight=program_page_weight(r,writer.flags);if(writer.group_fits(weight,s.members,r.load_ns_estimate)&&writer.group_overflows(weight,s.members,r.load_ns_estimate))writer.flush();writer.add(std::move(r));occurrences+=s.occurrences;return true;
}

// Exception-first fusion is enabled only after an owner-only full-source proof.
// Raw zone text order is not canonical label order (e.g. a-. vs a.); use the
// exact greedy canonical prefix maximum instead of assuming all flat RRs are P.
// Equality is owner-complete: a whole flat owner goes to P or E, never both.
template<class Consume> void source_lines23(int fd,uint64_t first,uint64_t end,Consume consume){
    constexpr size_t window=512*1024;std::vector<char>bytes(window+64);uint64_t at=first;
    while(at<end){size_t n=std::min<uint64_t>(window,end-at);pread_exact(fd,bytes.data(),n,at);
        if(n<end-at)while(n&&bytes[n-1]!='\n')--n;
        require(n&&bytes[n-1]=='\n',"fused profile needs bounded complete source lines");
        size_t p=0;while(p<n){const char*q=static_cast<const char*>(std::memchr(bytes.data()+p,'\n',n-p));require(q,"fused source newline");size_t next=q-bytes.data()+1;consume(std::string_view(bytes.data()+p,next-p),at+p);p=next;}at+=n;
    }
}
bool owner_token23(std::string_view line,std::string_view&owner){
    size_t p=0;while(p<line.size()&&space(line[p]))++p;if(p==line.size()||line[p]==';'||line[p]=='\n')return false;
    size_t b=p;while(p<line.size()&&!space(line[p])&&line[p]!='\n')++p;owner=line.substr(b,p-b);return true;
}
bool plain_owner23(std::string_view owner){
    if(owner.empty()||owner.back()!='.'||owner.size()>254)return false;
    for(unsigned char c:owner)if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'))return false;return true;
}
bool flat_label23(std::string_view owner,const std::string&suffix,std::string_view&label){
    if(owner.size()<=suffix.size()||owner.substr(owner.size()-suffix.size())!=suffix)return false;
    label=owner.substr(0,owner.size()-suffix.size());return label.size()<=63&&label.find('.')==std::string_view::npos;
}
struct GreedyFlat23 {
    std::array<char,64>last{},active{};size_t last_n=0,active_n=0;bool have_last=false,have_active=false,selected=false;
    explicit GreedyFlat23(const std::string&threshold){if(!threshold.empty()){last_n=threshold.size();require(last_n<=63,"fused threshold label bound");std::memcpy(last.data(),threshold.data(),last_n);have_last=true;}}
    bool choose(std::string_view label){
        if(have_active&&active_n==label.size()&&!std::memcmp(active.data(),label.data(),active_n))return selected;
        require(!label.empty()&&label.size()<=63,"fused label bound");active_n=label.size();std::memcpy(active.data(),label.data(),active_n);have_active=true;
        size_t n=std::min(last_n,label.size());int order=have_last?std::memcmp(last.data(),label.data(),n):-1;
        selected=!have_last||order<0||(order==0&&last_n<label.size());
        if(selected){last_n=label.size();std::memcpy(last.data(),label.data(),last_n);have_last=true;}return selected;
    }
};
struct FlatProbe23 {bool supported=true,has=false,first_done=false;std::string first,last,maximum;uint64_t first_end=0,records=0;};
struct FlatPlan23 {bool supported=true;std::vector<uint64_t>cuts;std::vector<std::string>prefix;std::string suffix;uint64_t records=0;double seconds=0;};
FlatPlan23 flat_plan23(int fd,uint64_t size,const std::string&origin_text,unsigned workers,unsigned parts){
    auto start=Clock::now();FlatPlan23 plan;plan.suffix="."+origin_text;plan.cuts.resize(parts+1);plan.prefix.resize(parts);std::vector<FlatProbe23>probes(parts);
    plan.cuts[0]=0;for(unsigned j=1;j<parts;++j)plan.cuts[j]=partition_boundary(fd,size*j/parts,size);plan.cuts[parts]=size;auto original=plan.cuts;
    std::atomic<unsigned>job{0};std::exception_ptr error;std::mutex mutex;std::vector<std::thread>threads;
    auto action=[&]{try{for(unsigned j;(j=job.fetch_add(1))<parts;){auto&p=probes[j];p.first_end=original[j+1];
        source_lines23(fd,original[j],original[j+1],[&](std::string_view line,uint64_t at){std::string_view owner,label;if(!owner_token23(line,owner))return;++p.records;
            if(!plain_owner23(owner)){p.supported=false;return;}
            if(!flat_label23(owner,plan.suffix,label))return;
            if(p.has){std::string_view previous=p.last;int cmp=previous.compare(owner);if(cmp>0)p.supported=false;
                if(!p.first_done&&owner!=p.first){p.first_done=true;p.first_end=at;}}
            else{p.first.assign(owner);p.maximum.assign(label);p.has=true;}
            if(std::string_view(p.maximum).compare(label)<0)p.maximum.assign(label);
            if(p.last!=owner)p.last.assign(owner);
        });}}
        catch(...){std::lock_guard<std::mutex>g(mutex);if(!error)error=std::current_exception();}};
    try{for(unsigned t=0;t<std::max(1u,workers);++t)threads.emplace_back(action);}catch(...){for(auto&t:threads)t.join();throw;}for(auto&t:threads)t.join();if(error)std::rethrow_exception(error);
    std::string previous,maximum;bool seen=false;
    for(unsigned j=0;j<parts;++j){const auto&p=probes[j];plan.records+=p.records;plan.supported&=p.supported;plan.prefix[j]=maximum;
        if(p.has){if(seen&&byte_less(p.first,previous))plan.supported=false;previous=p.last;seen=true;if(byte_less(maximum,p.maximum))maximum=p.maximum;}}
    // Move a boundary beyond a repeated filtered owner, not just its adjacent
    // raw lines. Nested E owners may occur between its flat RR occurrences.
    for(unsigned j=1;j<parts;++j){if(probes[j-1].has&&probes[j].has&&probes[j-1].last==probes[j].first){
        std::string owner=probes[j].first;unsigned k=j;uint64_t cut=probes[k].first_end;
        while(cut==original[k+1]&&k+1<parts&&(!probes[k+1].has||probes[k+1].first==owner)){
            ++k;cut=probes[k].has?probes[k].first_end:original[k+1];}
        plan.cuts[j]=cut;}
        plan.cuts[j]=std::max(plan.cuts[j],plan.cuts[j-1]);}
    if(!seen)plan.supported=false;plan.seconds=seconds_since(start);return plan;
}
std::string flat_key23(const std::string&label){std::string key;key.reserve(label.size()+1);for(unsigned char c:label)key.push_back(char(c+1));key.push_back('\0');return key;}

struct IrShard{uint64_t first=0,end=0,records=0,primary=0,exceptions=0,unique=0,ir_bytes=0,program_groups=0,plain_groups=0,borrowed_groups=0;fs::path dir;std::string minimum,maximum;double seconds=0;};
void normalize_ir_shard(IrShard&s,int fd,const std::string&origin_text,const std::string&origin,uint32_t flags,NsPoolBuilder&pool,NativeRunSorter&exceptions,std::mutex&lock,bool symbolic,bool borrowed,bool private_exceptions,const std::function<void(const IrFrame&)>*sink=nullptr,const std::function<bool(const std::string&,size_t)>*filter=nullptr,bool checked_flat_key=false){
    auto start=Clock::now();fs::create_directories(s.dir/"owner");File output=sink?File(nullptr,&std::fclose):open_file(s.dir/"primary.ir","wb");auto emit_frame=[&](const IrFrame&f){if(sink)(*sink)(f);else write_ir_frame(output.get(),f);};NativeRunSorter owner(s.dir/"owner",1,4);std::string current,last,cached_owner,cached_key;bool active=false,primary=false,has_last=false;
    std::vector<std::string_view>views;std::vector<NsPoolBuilder::BodyOccurrence>bodies;IrFrame quick_frame;Bytes program_identity;
    auto finish=[&]{if(!active)return;if(primary){
        bool borrowed_ready=borrowed&&owner.finish_owner_borrowed(views);
        if(borrowed_ready){
            bodies.clear();uint64_t estimate=12;bool has_ns=false;
            for(auto body:views){require(body.size()>=10,"borrowed IR body header");const auto*h=reinterpret_cast<const uint8_t*>(body.data());require(((size_t(h[8])<<8)|h[9])==body.size()-10,"borrowed IR RDLENGTH");
                if(!bodies.empty()&&bodies.back().body==body){require(bodies.back().multiplicity!=UINT64_MAX,"borrowed multiplicity overflow");++bodies.back().multiplicity;}
                else{bodies.push_back({body,1});estimate+=40+current.size()+body.size()-10;has_ns|=!h[0]&&h[1]==2;}}
            uint32_t id=0;bool pooled=symbolic&&has_ns&&pool.literal_ns_bodies(bodies,current,flags,id);
            if(symbolic&&has_ns&&!pooled){std::string relative=owner_from_key(current,std::string(1,'\0'),flags);relative.pop_back();borrowed_ns_definition(program_identity,bodies,relative);pooled=pool.intern_tagged(program_identity,id,'S');}
            if(!(flags&kNsec3NextKeyFlag)&&estimate<=kPageTarget){
                auto&f=quick_frame;f.key=current;f.bytes.clear();put_varint(f.bytes,pooled?uint64_t(id)+1:0);size_t literals=0;for(const auto&r:bodies){const auto*h=reinterpret_cast<const uint8_t*>(r.body.data());if(!pooled||h[0]||h[1]!=2)++literals;}put_varint(f.bytes,literals);
                for(const auto&r:bodies){const auto*h=reinterpret_cast<const uint8_t*>(r.body.data());if(pooled&&!h[0]&&h[1]==2)continue;put_varint(f.bytes,r.multiplicity);put_varint(f.bytes,r.body.size());f.bytes.insert(f.bytes.end(),r.body.begin(),r.body.end());}
                if(!has_last)s.minimum=current;s.maximum=current;s.unique+=bodies.size();if(pooled)++s.program_groups;else++s.plain_groups;++s.borrowed_groups;emit_frame(f);last=current;has_last=true;active=false;return;
            }
            // Uncommon programs use the exact sorted borrowed bodies below;
            // oversized/spilled owners retain the external streaming fallback.
        }
        if(!has_last)s.minimum=current;s.maximum=current;std::vector<Record>rows;uint64_t estimate=0;bool fragments=false;Record pending;bool has_pending=false;std::string previous;
        auto write_rows=[&](const std::vector<Record>&values,bool programs){IrFrame f=compile_owner_ir(current,values,pool,flags,programs);size_t p=0;uint64_t ref=get_varint(f.bytes.data(),f.bytes.size(),p);if(ref)++s.program_groups;else++s.plain_groups;emit_frame(f);};
        auto emit=[&](Record r){++s.unique;uint64_t n=40+r.key.size()+stored_rdata_size(r,flags);
            if(!fragments&&estimate+n+12>kPageTarget){for(const auto&old:rows)write_rows({old},false);rows.clear();fragments=true;}
            if(fragments)write_rows({r},false);else{estimate+=n;rows.push_back(std::move(r));}
        };
        if(borrowed_ready){for(const auto&r:bodies){Record value=known_body_record(current,r.body);value.multiplicity=r.multiplicity;emit(std::move(value));}}
        else owner.finish_owner_body([&](std::string_view body){if(has_pending&&previous==body){require(pending.multiplicity!=UINT64_MAX,"owner IR multiplicity overflow");++pending.multiplicity;return;}if(has_pending)emit(std::move(pending));pending=known_body_record(current,body);previous.assign(body);has_pending=true;});
        if(has_pending)emit(std::move(pending));if(!rows.empty())write_rows(rows,symbolic);last=current;has_last=true;
    }active=false;};
    parse_range(fd,s.first,s.end,origin_text,[&](const std::string&wire){size_t n=wire_name_length(reinterpret_cast<const uint8_t*>(wire.data()),wire.size());if(filter&&!(*filter)(wire,n))return;if(cached_owner.size()!=n||std::memcmp(cached_owner.data(),wire.data(),n)!=0){cached_owner.assign(wire.data(),n);if(checked_flat_key){
            require(filter&&(flags&kCompactKeyFlag),"checked flat key outside proven fused profile");size_t label=static_cast<unsigned char>(wire[0]);
            require(label&&label<=63&&n==1+label+origin.size()&&!std::memcmp(wire.data()+1+label,origin.data(),origin.size()),"checked flat key owner/origin mismatch");
            cached_key.resize(label+1);for(size_t i=0;i<label;++i){unsigned char c=wire[i+1];require(c<254,"checked flat key non-ASCII proof mismatch");cached_key[i]=char(c+1);}cached_key[label]=0;
        }else cached_key=make_key(cached_owner,origin,flags);}const auto&key=cached_key;
        if(!active||key!=current){finish();current=key;active=true;primary=std::count(key.begin(),key.end(),'\0')<=1&&(!has_last||byte_less(last,key));}
        ++s.records;if(primary){owner.add({},std::string_view(wire).substr(n));++s.primary;}else{if(private_exceptions)exceptions.add(key,wire);else{std::lock_guard<std::mutex>guard(lock);exceptions.add(key,wire);}++s.exceptions;}
    });finish();if(output){syscheck(std::fflush(output.get())==0,"flush primary owner IR");s.ir_bytes=::ftello(output.get());}else s.ir_bytes=0;s.seconds=seconds_since(start);
}
uint64_t repair_ir_boundary(IrShard&s,const std::string&threshold,const std::string&origin,uint32_t flags,const NsPoolBuilder&pool,const NsPoolReader&reader,NativeRunSorter&exceptions){
    if(!s.primary||byte_less(threshold,s.minimum))return 0;auto input=open_file(s.dir/"primary.ir","rb"),output=open_file(s.dir/"primary.repaired.ir","wb");IrFrame frame;uint64_t moved=0,unique=0;bool kept=false;
    while(read_ir_frame(input.get(),frame)){
        if(!byte_less(threshold,frame.key)){auto rows=interpret_owner_ir(frame,pool,reader,flags,false);moved+=group_occurrences(rows);unique+=rows.size();for(const auto&r:rows){std::string wire=record_wire(r,origin,nullptr,flags);for(uint64_t n=0;n<r.multiplicity;++n)exceptions.add(frame.key,wire);}}
        else{if(!kept){s.minimum=frame.key;kept=true;}write_ir_frame(output.get(),frame);}
    }
    require(moved<=s.primary&&unique<=s.unique,"IR boundary count underflow");s.primary-=moved;s.exceptions+=moved;s.unique-=unique;if(!s.primary){s.minimum.clear();s.maximum.clear();}syscheck(std::fflush(output.get())==0,"flush IR boundary repair");s.ir_bytes=::ftello(output.get());input.reset();output.reset();fs::rename(s.dir/"primary.ir",s.dir/"primary.before_boundary.ir");fs::rename(s.dir/"primary.repaired.ir",s.dir/"primary.ir");return moved;
}
struct IrMerged{fs::path dir;uint64_t pages=0,unique=0,primary_occurrences=0,exception_occurrences=0,program_groups=0,matched_owners=0;double seconds=0;};
uint64_t merge_exception_routes(const std::vector<IrShard>&shards,unsigned target,const fs::path&out){
    std::vector<File>inputs;std::vector<SortFrame>frames(shards.size());auto compare=[&](unsigned a,unsigned b){return frame_less(frames[b],frames[a]);};std::priority_queue<unsigned,std::vector<unsigned>,decltype(compare)>queue(compare);
    for(unsigned i=0;i<shards.size();++i){inputs.push_back(open_file(shards[i].dir/("route_"+std::to_string(target)+".bin"),"rb"));if(read_sort_frame(inputs.back().get(),frames[i]))queue.push(i);}
    auto output=open_file(out,"wb");uint64_t n=0;while(!queue.empty()){unsigned i=queue.top();queue.pop();write_sort_frame(output.get(),frames[i].key,frames[i].wire);++n;if(read_sort_frame(inputs[i].get(),frames[i]))queue.push(i);}syscheck(std::fflush(output.get())==0,"flush range-merged exceptions");return n;
}
IrMerged compile_ir_range(const IrShard&s,const fs::path&exception_file,const fs::path&dir,const std::string&origin,uint32_t flags,NsPoolBuilder&pool,const Bytes&pool_bytes,const ImageHeader&pool_header,bool direct,StreamPages*stream=nullptr,unsigned partition=0,RetiredScratch*retire=nullptr){
    auto start=Clock::now();uint64_t programs_before=symbolic_ns_program_groups;fs::create_directories(dir/"matching_owner");MemoryPage memory;File output=stream?File(::open_memstream(&memory.data,&memory.bytes),&std::fclose):open_file(dir/"pages.bin","wb");syscheck(output!=nullptr,"open compiler page stream");auto index=open_file(dir/"index.bin","wb"),primary=open_file(s.dir/"primary.ir",retire?"r+b":"rb"),except=open_file(exception_file,retire?"r+b":"rb");
    NsPoolReader reader(pool_bytes.data(),pool_bytes.size(),pool_header,&pool);OutputPages writer{output.get(),index.get(),&pool,flags};NativeRunSorter matching(dir/"matching_owner",1,4);IrFrame frame;SortFrame exception;bool hp=read_ir_frame(primary.get(),frame),he=read_sort_frame(except.get(),exception);IrMerged result;result.dir=dir;uint64_t ordinal=0;
    if(stream)writer.account=[&](const PageIndex&entry){syscheck(std::fflush(output.get())==0,"flush encoded memory page");require(entry.offset==0&&entry.encoded_size<=memory.bytes,"memory page bounds");Bytes bytes(memory.data,memory.data+entry.encoded_size);stream->push(partition,std::move(bytes));PageIndex token=entry;token.offset=ordinal++;write_all(index.get(),&token,sizeof(token));syscheck(::fseeko(output.get(),0,SEEK_SET)==0,"rewind encoded memory page");};
    uint64_t p_scanned=hp?6+frame.key.size()+frame.bytes.size():0,e_scanned=he?16+exception.key.size()+exception.wire.size():0,p_retired=0,e_retired=0;
    auto advance_p=[&]{hp=read_ir_frame(primary.get(),frame);if(retire){if(hp)p_scanned+=6+frame.key.size()+frame.bytes.size();if(!hp||p_scanned>=RetiredScratch::checkpoint){retire->advance(primary.get(),p_retired);p_scanned=0;}}};
    auto advance_e=[&]{he=read_sort_frame(except.get(),exception);if(retire){if(he)e_scanned+=16+exception.key.size()+exception.wire.size();if(!he||e_scanned>=RetiredScratch::checkpoint){retire->advance(except.get(),e_retired);e_scanned=0;}}};
    while(hp||he){
        if(hp&&(!he||byte_less(frame.key,exception.key))){if(!(direct&&add_pure_owner_program(writer,frame,pool,result.primary_occurrences))){auto rows=interpret_owner_ir(frame,pool,reader,flags,direct);result.primary_occurrences+=group_occurrences(rows);add_complete_owner(writer,std::move(rows));}advance_p();continue;}
        if(he&&(!hp||byte_less(exception.key,frame.key))){std::string key=exception.key,wire=exception.wire;uint64_t n=0;do{++n;++result.exception_occurrences;advance_e();}while(he&&exception.key==key&&exception.wire==wire);Record r=known_owner_record(key,wire);r.multiplicity=n;writer.add(std::move(r));continue;}
        std::string key=frame.key;++result.matched_owners;
#if ZIMDB_RULE_ALGEBRA
        {IrFrame original=frame;advance_p();require(!hp||frame.key!=key,"primary rule owner is not unique");std::vector<RuleDelta>ops;
         while(he&&exception.key==key){Record r=known_owner_record(key,exception.wire);ops.push_back({std::move(r),true});++result.exception_occurrences;advance_e();}
         auto applied=rule_apply(original,ops,pool,reader,flags,direct&&rule_guard_enabled);result.primary_occurrences+=applied.base_occurrences;add_complete_owner(writer,std::move(applied.rows));continue;}
#endif
        auto member=[&](const Record&r){auto body=rr_body(r);size_t n=body.size();body.resize(n+8);std::memcpy(body.data()+n,&r.multiplicity,8);matching.add({},std::string_view(reinterpret_cast<const char*>(body.data()),body.size()));};
        while(hp&&frame.key==key){auto rows=interpret_owner_ir(frame,pool,reader,flags,false);result.primary_occurrences+=group_occurrences(rows);for(const auto&r:rows)member(r);advance_p();}
        while(he&&exception.key==key){Record r=known_owner_record(key,exception.wire);member(r);++result.exception_occurrences;advance_e();}
        std::string previous;uint64_t count=0;
        auto emit=[&]{if(!count)return;Record r=known_body_record(key,previous);r.multiplicity=count;writer.add(std::move(r));};
        matching.finish_owner_body([&](std::string_view tuple){require(tuple.size()>=18,"matching owner frame");std::string_view body=tuple.substr(0,tuple.size()-8);uint64_t n=0;std::memcpy(&n,tuple.data()+tuple.size()-8,8);require(n,"zero matching multiplicity");if(count&&previous!=body){emit();count=0;}if(!count)previous.assign(body);require(n<=UINT64_MAX-count,"matched multiplicity overflow");count+=n;});emit();
    }
    writer.flush();require(result.primary_occurrences==s.primary&&result.exception_occurrences==s.exceptions,"IR compiler lost source occurrences");syscheck(std::fflush(output.get())==0&&std::fflush(index.get())==0,"flush compiled IR range");result.pages=writer.pages;result.unique=writer.unique;result.program_groups=symbolic_ns_program_groups-programs_before;result.seconds=seconds_since(start);return result;
}

void extract_exceptions23(IrShard&s,int fd,const FlatPlan23&plan,unsigned part,const std::string&origin_text,const std::string&origin,uint32_t flags,NativeRunSorter&sorter,std::mutex&lock,bool local){
    fs::create_directories(s.dir);GreedyFlat23 classify(plan.prefix[part]);std::string first_label,last_label;std::vector<char>batch;batch.reserve(512*1024+64);uint64_t pending=0,parsed=0;
    auto flush=[&]{if(!pending)return;size_t n=batch.size();batch.resize(n+64,0);uint64_t expected=pending;
        uint64_t count=parse_bytes(batch.data(),n,origin_text,[&](const std::string&wire){size_t name=wire_name_length(reinterpret_cast<const uint8_t*>(wire.data()),wire.size());std::string key=make_key(std::string(wire.data(),name),origin,flags);if(local)sorter.add(key,wire);else{std::lock_guard<std::mutex>g(lock);sorter.add(key,wire);}});
        require(count==expected,"fused exception parser count");parsed+=count;require(parsed<=s.exceptions,"fused parsed exception overflow");batch.clear();pending=0;};
    source_lines23(fd,s.first,s.end,[&](std::string_view line,uint64_t){std::string_view owner,label;if(!owner_token23(line,owner))return;++s.records;
        bool primary=flat_label23(owner,plan.suffix,label)&&classify.choose(label);
        if(primary){++s.primary;if(first_label.empty())first_label.assign(label);last_label.assign(label);return;}
        ++s.exceptions;if(!batch.empty()&&batch.size()+line.size()>512*1024)flush();batch.insert(batch.end(),line.begin(),line.end());++pending;});flush();
    require(parsed==s.exceptions,"fused exception extraction lost records");if(s.primary){s.minimum=flat_key23(first_label);s.maximum=flat_key23(last_label);}
}
IrMerged compile_fused23(IrShard&s,int fd,const FlatPlan23&plan,unsigned partition,const fs::path&exception_file,const fs::path&dir,const std::string&origin_text,const std::string&origin,uint32_t flags,NsPoolBuilder&pool,const Bytes&pool_bytes,const ImageHeader&pool_header,bool symbolic,bool borrowed,bool direct,StreamPages*stream,RetiredScratch*retire,bool checked_flat_key){
    auto start=Clock::now();uint64_t programs_before=symbolic_ns_program_groups;fs::create_directories(dir);MemoryPage memory;File output=stream?File(::open_memstream(&memory.data,&memory.bytes),&std::fclose):open_file(dir/"pages.bin","wb");syscheck(output!=nullptr,"open fused page stream");auto index=open_file(dir/"index.bin","wb"),except=open_file(exception_file,retire?"r+b":"rb");
    NsPoolReader reader(pool_bytes.data(),pool_bytes.size(),pool_header,&pool);OutputPages writer{output.get(),index.get(),&pool,flags};IrMerged result;result.dir=dir;uint64_t ordinal=0,scanned=0,retired=0;SortFrame exception;bool he=read_sort_frame(except.get(),exception);
    if(stream)writer.account=[&](const PageIndex&entry){syscheck(std::fflush(output.get())==0,"flush fused memory page");require(entry.offset==0&&entry.encoded_size<=memory.bytes,"fused memory page bounds");Bytes bytes(memory.data,memory.data+entry.encoded_size);stream->push(partition,std::move(bytes));PageIndex token=entry;token.offset=ordinal++;write_all(index.get(),&token,sizeof(token));syscheck(::fseeko(output.get(),0,SEEK_SET)==0,"rewind fused memory page");};
    auto advance_e=[&]{he=read_sort_frame(except.get(),exception);if(retire){if(he)scanned+=16+exception.key.size()+exception.wire.size();if(!he||scanned>=RetiredScratch::checkpoint){retire->advance(except.get(),retired);scanned=0;}}};
    auto emit_exception=[&]{std::string key=exception.key,wire=exception.wire;uint64_t count=0;do{++count;++result.exception_occurrences;advance_e();}while(he&&exception.key==key&&exception.wire==wire);Record r=known_owner_record(key,wire);r.multiplicity=count;writer.add(std::move(r));};
    std::function<void(const IrFrame&)>sink=[&](const IrFrame&frame){
        while(he&&byte_less(exception.key,frame.key))emit_exception();require(!he||exception.key!=frame.key,"fused P/E owner classes overlap");
        if(!(direct&&add_pure_owner_program(writer,frame,pool,result.primary_occurrences))){auto rows=interpret_owner_ir(frame,pool,reader,flags,direct);result.primary_occurrences+=group_occurrences(rows);add_complete_owner(writer,std::move(rows));}};
    GreedyFlat23 classify(plan.prefix[partition]);std::string cached_owner;bool selected=false;
    std::function<bool(const std::string&,size_t)>filter=[&](const std::string&wire,size_t n){
        if(cached_owner.size()==n&&!std::memcmp(cached_owner.data(),wire.data(),n))return selected;cached_owner.assign(wire.data(),n);
        size_t label=static_cast<unsigned char>(wire[0]);selected=label&&label<=63&&n==1+label+origin.size()&&!std::memcmp(wire.data()+1+label,origin.data(),origin.size())&&classify.choose(std::string_view(wire.data()+1,label));return selected;};
    IrShard normalized;normalized.first=s.first;normalized.end=s.end;normalized.dir=s.dir;std::mutex unused;NativeRunSorter no_exceptions(dir/"unused_exception_sort",1,4);fs::create_directories(dir/"unused_exception_sort");
    normalize_ir_shard(normalized,fd,origin_text,origin,flags,pool,no_exceptions,unused,symbolic,borrowed,true,&sink,&filter,checked_flat_key);
    require(normalized.primary==s.primary&&normalized.exceptions==0,"fused primary classification differs between text and parsed wire");
    while(he)emit_exception();writer.flush();require(result.primary_occurrences==s.primary&&result.exception_occurrences==s.exceptions,"fused compiler lost source occurrences");
    s.ir_bytes=0;s.unique=normalized.unique;s.program_groups=normalized.program_groups;s.plain_groups=normalized.plain_groups;s.borrowed_groups=normalized.borrowed_groups;
    syscheck(std::fflush(output.get())==0&&std::fflush(index.get())==0,"flush fused range");result.pages=writer.pages;result.unique=writer.unique;result.program_groups=symbolic_ns_program_groups-programs_before;result.seconds=seconds_since(start);return result;
}

int program_build(const Options&options){
    const uint16_t endian=1;require(*reinterpret_cast<const uint8_t*>(&endian)==1,"native v1 requires little-endian host");
#if ZIMDB_PROGRAM_PAGE_BUDGET
    program_page_budget_enabled=options.get("program-page-budget","1")=="1";
    program_page_expanded_limit=std::stoull(options.get("page-expanded-work-limit","1048576"));require(program_page_expanded_limit>=kPageTarget&&program_page_expanded_limit<=64*1024*1024,"program expansion budget bound");
    page_budget_input_rows=0;page_budget_symbols=0;page_budget_verified=0;page_budget_max_raw=0;page_budget_max_bound=0;page_budget_max_logical=0;page_budget_max_expanded=0;
#endif
#if ZIMDB_RULE_ALGEBRA
    rule_guard_enabled=options.get("rule-guard","1")=="1";
#endif
    auto start=Clock::now();fs::path input=options.need("zone"),out=options.need("out"),work=options.need("work");require(!fs::exists(out)&&(!fs::exists(work)||fs::is_empty(work)),"program loader needs fresh output/work");fs::create_directories(work);fs::create_directories(out.parent_path());
    unsigned workers=std::stoul(options.get("normalize-workers","16"));require(workers>=1&&workers<=16,"worker bound");constexpr unsigned parts=16;bool symbolic=options.get("symbolic-ir","1")=="1",direct=options.get("direct-program","1")=="1",borrowed=options.get("borrowed-owner","1")=="1",parallel_exceptions=options.get("parallel-exceptions","1")=="1";std::string origin_text=options.need("origin"),origin=name_wire(origin_text);
    uint32_t flags=kFrontFlag|kCowIndexFlag|kCompactKeyFlag|kRrsetPageFlag|kNsPoolFlag|kColumnPageFlag|kNsTemplateFlag|kNsec3PageLinkFlag;InputFd source(input);struct stat before{},after{};syscheck(::fstat(source.fd,&before)==0&&before.st_size>0,"stat owner-program input");
    bool checked_flat_key=options.get("checked-flat-key","1")=="1";bool fused_requested=options.get("fused-exceptions","1")=="1";std::future<FlatPlan23>plan_future;
    unsigned seed_mib=std::stoul(options.get("seed-mib","256"));require(seed_mib>=1&&seed_mib<=1024,"dictionary seed bound");NsPoolBuilder pool(65536);std::vector<Record>seed;size_t estimate=12;auto seed_start=Clock::now();auto flush_seed=[&]{if(seed.empty())return;std::sort(seed.begin(),seed.end(),[&](const auto&a,const auto&b){if(a.key!=b.key)return byte_less(a.key,b.key);return canonical_record_less(a,b);});encode_page(seed,false,true,flags,&pool);seed.clear();estimate=12;};uint64_t seed_end=seed_record_boundary(source.fd,std::min<uint64_t>(uint64_t(seed_mib)*1024*1024,before.st_size),before.st_size);
    if(fused_requested)plan_future=std::async(workers>1?std::launch::async:std::launch::deferred,[&]{return flat_plan23(source.fd,before.st_size,origin_text,workers>1?workers-1:1,parts);});
    parse_range(source.fd,0,seed_end,origin_text,[&](const std::string&wire){Record r=record_from_wire(wire,origin,flags);size_t n=40+r.key.size()+stored_rdata_size(r,flags);if(!seed.empty()&&estimate+n>kPageTarget)flush_seed();estimate+=n;seed.push_back(std::move(r));});flush_seed();pool.freeze();pool.prepare_literal_groups();pool.prepare_program_statistics();double seed_seconds=seconds_since(seed_start);FlatPlan23 plan;if(fused_requested)plan=plan_future.get();bool fused=fused_requested&&plan.supported;
    auto pool_file=open_file(work/"pool.bin","w+b");ImageHeader pool_header{};write_all(pool_file.get(),&pool_header,sizeof(pool_header));auto pm=pool.write(pool_file.get());std::memcpy(pool_header.reserved+sizeof(CowIndexMeta),&pm,sizeof(pm));off_t pool_length=::ftello(pool_file.get());syscheck(std::fflush(pool_file.get())==0,"flush program pool");Bytes pool_bytes(pool_length);pread_exact(::fileno(pool_file.get()),pool_bytes.data(),pool_bytes.size(),0);NsPoolReader boundary_reader(pool_bytes.data(),pool_bytes.size(),pool_header,&pool);
    std::vector<IrShard>shards(parts);uint64_t last=0;for(unsigned j=0;j<parts;++j){auto&s=shards[j];s.first=fused?plan.cuts[j]:last;s.end=fused?plan.cuts[j+1]:(j+1==parts?before.st_size:partition_boundary(source.fd,uint64_t(before.st_size)*(j+1)/parts,before.st_size));require(s.end>=s.first,"IR byte partition overlap");last=s.end;s.dir=work/("shard_"+std::to_string(j));}
    // Both routes reserve exactly sixteen MiB of exception-sort arenas. The
    // algorithm changes ownership and merge scheduling, not the memory budget.
    std::vector<std::unique_ptr<NativeRunSorter>>exception_sorters;for(unsigned j=0;j<(parallel_exceptions?parts:1);++j){auto d=work/("exception_sort_"+std::to_string(j));fs::create_directories(d);exception_sorters.push_back(std::make_unique<NativeRunSorter>(d,parallel_exceptions?1:16,16));}
    std::mutex lock,error_lock;std::atomic<unsigned>job{0};std::exception_ptr error;std::vector<std::thread>threads;auto normalize_start=Clock::now();
    auto run_parts=[&](const std::function<void(unsigned)>&action){job=0;error=nullptr;threads.clear();try{for(unsigned t=0;t<workers;++t)threads.emplace_back([&]{try{for(unsigned j;(j=job.fetch_add(1))<parts;)action(j);}catch(...){std::lock_guard<std::mutex>g(error_lock);if(!error)error=std::current_exception();}});}catch(...){for(auto&t:threads)if(t.joinable())t.join();throw;}for(auto&t:threads)t.join();if(error)std::rethrow_exception(error);};
    run_parts([&](unsigned j){if(fused)extract_exceptions23(shards[j],source.fd,plan,j,origin_text,origin,flags,*exception_sorters[parallel_exceptions?j:0],lock,parallel_exceptions);else normalize_ir_shard(shards[j],source.fd,origin_text,origin,flags,pool,*exception_sorters[parallel_exceptions?j:0],lock,symbolic,borrowed,parallel_exceptions);});double normalize_seconds=seconds_since(normalize_start);
    uint64_t boundary_moved=0;std::string previous;bool active=false;for(auto&s:shards){if(active&&!fused)boundary_moved+=repair_ir_boundary(s,previous,origin,flags,pool,boundary_reader,*exception_sorters[0]);if(s.primary){require(!active||byte_less(previous,s.minimum),"IR natural ranges overlap after repair");previous=s.maximum;active=true;}}
    uint64_t occurrences=0,primary_count=0,exception_count=0,ir_bytes=0,ir_programs=0;for(const auto&s:shards){occurrences+=s.records;primary_count+=s.primary;exception_count+=s.exceptions;ir_bytes+=s.ir_bytes;ir_programs+=s.program_groups;}
    if(fused)require(occurrences==plan.records,"fused owner profile/source count mismatch");
    stage("owner_program_ir_ready",seconds_since(start),"\"rr_occurrences\":"+std::to_string(occurrences)+",\"IR_bytes\":"+std::to_string(ir_bytes)+",\"shared_owner_programs\":"+std::to_string(ir_programs));
    auto route_start=Clock::now();std::vector<unsigned>ranges;for(unsigned j=0;j<parts;++j)if(shards[j].primary)ranges.push_back(j);if(ranges.empty())ranges.push_back(0);std::vector<uint64_t>routed_counts(parts);
    auto split_routes=[&](unsigned j,bool local){auto&sorter=*exception_sorters[j];sorter.finish_runs();sorter.prepare_merges();std::vector<File>routes;for(unsigned k=0;k<parts;++k)routes.push_back(open_file(local?shards[j].dir/("route_"+std::to_string(k)+".bin"):work/("exceptions_"+std::to_string(k)+".bin"),"wb"));size_t range=0;
        sorter.final_merge([&](const SortFrame&frame){while(range+1<ranges.size()&&!byte_less(frame.key,shards[ranges[range+1]].minimum))++range;unsigned k=ranges[range];write_sort_frame(routes[k].get(),frame.key,frame.wire);if(!local)++routed_counts[k];});for(auto&f:routes)syscheck(std::fflush(f.get())==0,"flush split exception route");};
    if(parallel_exceptions){run_parts([&](unsigned j){split_routes(j,true);});run_parts([&](unsigned j){routed_counts[j]=merge_exception_routes(shards,j,work/("exceptions_"+std::to_string(j)+".bin"));});}else split_routes(0,false);
    uint64_t routed_total=0;for(unsigned j=0;j<parts;++j){routed_total+=routed_counts[j];shards[j].exceptions=routed_counts[j];}require(routed_total==exception_count,"IR exception route count");double route_seconds=seconds_since(route_start);
    bool streaming=options.get("streaming-assembly","1")=="1",retire_ir=options.get("retire-ir","1")=="1";bool ready_schedule=options.get("ready-schedule","1")=="1";StreamPages pipeline(parts,ready_schedule);RetiredScratch retirement;
    // Create the unpublished image early. Only the writer touches its FILE
    // until join; only the final fsync/link/dir-fsync makes it visible.
    auto concatenate_start=Clock::now();fs::path temporary=out;temporary+=".tmp."+std::to_string(::getpid());int fd=::open(temporary.c_str(),O_CREAT|O_EXCL|O_RDWR,0644);syscheck(fd>=0,"create program image");File output(::fdopen(fd,"w+b"),&std::fclose);syscheck(output!=nullptr,"fdopen program image");std::setvbuf(output.get(),nullptr,_IOFBF,65536);ImageHeader header{};std::memcpy(header.magic,"ZIMDNS1\0",8);header.version=kVersion;header.flags=flags;header.occurrences=occurrences;header.page_target=kPageTarget;header.requested_codec=2;header.origin_length=origin.size();header.header_size=sizeof(header);std::memcpy(header.origin,origin.data(),origin.size());write_all(output.get(),&header,sizeof(header));
    std::vector<IrMerged>merged(parts);job=0;error=nullptr;threads.clear();std::exception_ptr writer_error;std::thread writer_thread;auto compile_start=Clock::now();
    if(streaming)writer_thread=std::thread([&]{try{pipeline.drain(output.get(),workers);}catch(...){ {std::lock_guard<std::mutex>g(error_lock);if(!error)error=std::current_exception();}pipeline.cancel();}});
    try{for(unsigned t=0;t<workers;++t)threads.emplace_back([&]{try{for(unsigned j;(j=job.fetch_add(1))<parts;){if(fused)merged[j]=compile_fused23(shards[j],source.fd,plan,j,work/("exceptions_"+std::to_string(j)+".bin"),work/("compiled_"+std::to_string(j)),origin_text,origin,flags,pool,pool_bytes,pool_header,symbolic,borrowed,direct,streaming?&pipeline:nullptr,retire_ir?&retirement:nullptr,checked_flat_key);else merged[j]=compile_ir_range(shards[j],work/("exceptions_"+std::to_string(j)+".bin"),work/("compiled_"+std::to_string(j)),origin,flags,pool,pool_bytes,pool_header,direct,streaming?&pipeline:nullptr,j,retire_ir?&retirement:nullptr);if(streaming)pipeline.close(j);}}catch(...){std::lock_guard<std::mutex>g(error_lock);if(!error)error=std::current_exception();pipeline.cancel();}});}catch(...){pipeline.cancel();for(auto&t:threads)if(t.joinable())t.join();if(writer_thread.joinable())writer_thread.join();throw;}
    for(auto&t:threads)t.join();if(writer_thread.joinable())writer_thread.join();if(writer_error)std::rethrow_exception(writer_error);if(error)std::rethrow_exception(error);double compile_seconds=seconds_since(compile_start);concatenate_start=Clock::now();CowStore store(output.get());CowSequenceBuilder tree(store);std::string fence;bool first=true;uint64_t compiled_programs=0,compiled_occurrences=0;
    for(unsigned partition=0;partition<parts;++partition){const auto&s=merged[partition];auto index=open_file(s.dir/"index.bin","rb");std::unique_ptr<InputFd>data;if(!streaming)data=std::make_unique<InputFd>(s.dir/"pages.bin");PageIndex d{};uint64_t pages=0,unique=0;while(std::fread(&d,sizeof(d),1,index.get())==1){std::string next=index_key(d);require(first||!byte_less(next,fence),"compiled IR range order");first=false;fence=std::move(next);if(streaming){require(d.offset==pages&&pages<pipeline.offsets[partition].size(),"streamed descriptor ordinal");auto extent=pipeline.offsets[partition][pages];require(extent.second==d.encoded_size,"streamed extent size");d.offset=extent.first;}else{Bytes bytes(d.encoded_size);pread_exact(data->fd,bytes.data(),bytes.size(),d.offset);off_t offset=::ftello(output.get());syscheck(offset>=0,"program extent offset");d.offset=offset;write_all(output.get(),bytes.data(),bytes.size());}tree.add(d);++pages;unique+=d.record_count;}require(!std::ferror(index.get())&&pages==s.pages&&unique==s.unique,"compiled IR page count");if(streaming)require(pages==pipeline.offsets[partition].size(),"orphan streamed extent");header.page_count+=pages;header.unique_records+=unique;compiled_programs+=s.program_groups;compiled_occurrences+=s.primary_occurrences+s.exception_occurrences;}
    require(compiled_occurrences==occurrences,"compiled program occurrence total mismatch");auto final_pool=pool.write(output.get());std::memcpy(header.reserved+sizeof(CowIndexMeta),&final_pool,sizeof(final_pool));store.snapshot(header,tree.finish());syscheck(::fseeko(output.get(),0,SEEK_SET)==0,"seek program image header");write_all(output.get(),&header,sizeof(header));syscheck(std::fflush(output.get())==0,"flush program image");double concatenate_seconds=seconds_since(concatenate_start);syscheck(::fstat(source.fd,&after)==0&&same_delta_file(before,after),"program source changed");auto sync_start=Clock::now();syscheck(::fsync(fd)==0,"fsync program image");output.reset();syscheck(::link(temporary.c_str(),out.c_str())==0,"publish program image");syscheck(::unlink(temporary.c_str())==0,"unlink program image temporary");sync_directory(out.parent_path());double fsync_seconds=seconds_since(sync_start);rusage usage{};getrusage(RUSAGE_SELF,&usage);
    if(fused){ir_programs=0;for(const auto&s:shards)ir_programs+=s.program_groups;}
    std::string summary="{\"status\":\"BUILT_PENDING_EXTERNAL_VALIDATION\",\"algorithm\":\"context_preserving_owner_program_IR\",\"normalization_workers\":"+std::to_string(workers)+",\"fixed_partitions\":16,\"symbolic_ir\":"+(symbolic?std::string("true"):std::string("false"))+",\"direct_program\":"+(direct?std::string("true"):std::string("false"))+",\"word_hash\":"+(ZIMDB_WORD_HASH?std::string("true"):std::string("false"))+",\"rr_occurrences\":"+std::to_string(occurrences)+",\"unique_rrs\":"+std::to_string(header.unique_records)+",\"primary_occurrences\":"+std::to_string(primary_count)+",\"exception_occurrences\":"+std::to_string(exception_count)+",\"owner_IR_bytes\":"+std::to_string(ir_bytes)+",\"IR_shared_program_groups\":"+std::to_string(ir_programs)+",\"directly_compiled_program_groups\":"+std::to_string(compiled_programs)+",\"boundary_repair_occurrences\":"+std::to_string(boundary_moved)+",\"pages\":"+std::to_string(header.page_count)+",\"image_bytes\":"+std::to_string(fs::file_size(out))+",\"seed_seconds\":"+std::to_string(seed_seconds)+",\"normalize_seconds\":"+std::to_string(normalize_seconds)+",\"exception_route_seconds\":"+std::to_string(route_seconds)+",\"compile_seconds\":"+std::to_string(compile_seconds)+",\"concatenate_seconds\":"+std::to_string(concatenate_seconds)+",\"fsync_seconds\":"+std::to_string(fsync_seconds)+",\"total_seconds\":"+std::to_string(seconds_since(start))+",\"self_hwm_kib\":"+std::to_string(usage.ru_maxrss)+"}";
    summary.pop_back();summary+=",\"seed_input_bytes\":"+std::to_string(seed_end)+",\"streaming_assembly\":"+std::string(streaming?"true":"false")+",\"streamed_page_bytes\":"+std::to_string(pipeline.written)+",\"stream_queue_peak_bytes\":"+std::to_string(pipeline.peak.load())+",\"writeback_hint_calls\":"+std::to_string(pipeline.hint_calls)+",\"ready_schedule\":"+std::string(ready_schedule?"true":"false")+",\"writer_empty_waits\":"+std::to_string(pipeline.empty_waits)+",\"retire_ir\":"+std::string(retire_ir?"true":"false")+",\"retired_scratch_bytes\":"+std::to_string(retirement.bytes.load())+",\"scratch_retire_calls\":"+std::to_string(retirement.calls.load())+",\"scratch_retire_unsupported\":"+std::string(retirement.unsupported?"true":"false")+",\"writeback_hint_unsupported\":"+std::string(pipeline.hint_unsupported?"true":"false")+"}";
    uint64_t borrowed_groups=0;for(const auto&s:shards)borrowed_groups+=s.borrowed_groups;summary.pop_back();summary+=",\"parallel_exceptions\":"+std::string(parallel_exceptions?"true":"false")+",\"exception_sort_workspace_bytes\":16777216,\"borrowed_owner\":"+std::string(borrowed?"true":"false")+",\"borrowed_owner_groups\":"+std::to_string(borrowed_groups)+"}";
    summary.pop_back();summary+=",\"fused_exceptions_requested\":"+std::string(fused_requested?"true":"false")+",\"fused_exceptions\":"+std::string(fused?"true":"false")+",\"owner_profile_supported\":"+std::string(fused_requested&&plan.supported?"true":"false")+",\"owner_profile_seconds\":"+std::to_string(plan.seconds)+",\"profile_source_records\":"+std::to_string(plan.records)+"}";
    summary.pop_back();summary+=",\"checked_flat_key\":"+std::string(fused&&checked_flat_key?"true":"false")+"}";
#if ZIMDB_RULE_ALGEBRA
    summary.pop_back();summary+=",\"rule_algebra\":true,\"rule_guard_calls\":"+std::to_string(rule_guard_calls.load())+",\"rule_guard_reuses\":"+std::to_string(rule_guard_reuse.load())+",\"IR_expanded_shared_groups\":"+std::to_string(rule_decode_groups.load())+",\"IR_expanded_shared_members\":"+std::to_string(rule_decode_members.load())+"}";
#endif
#if ZIMDB_RULE_ALGEBRA
    summary.pop_back();summary+=",\"rule_symbolic_members_scanned\":"+std::to_string(rule_symbolic_members_scanned.load())+",\"rule_template_operations\":"+std::to_string(rule_template_operations.load())+"}";
#endif
#if ZIMDB_PROGRAM_PAGE_BUDGET
    summary.pop_back();summary+=",\"program_page_budget\":"+std::string(program_page_budget_enabled?"true":"false")+",\"page_budget_input_rows\":"+std::to_string(page_budget_input_rows.load())+",\"page_budget_symbolic_rows\":"+std::to_string(page_budget_symbols.load())+",\"page_budget_verified_pages\":"+std::to_string(page_budget_verified.load())+",\"page_budget_max_raw_bytes\":"+std::to_string(page_budget_max_raw.load())+",\"page_budget_max_bound_bytes\":"+std::to_string(page_budget_max_bound.load())+",\"page_budget_max_logical_members\":"+std::to_string(page_budget_max_logical.load())+",\"page_budget_max_expanded_work\":"+std::to_string(page_budget_max_expanded.load())+",\"page_expanded_work_limit\":"+std::to_string(program_page_expanded_limit)+"}";
#endif
    if(!options.get("stats").empty()){std::ofstream stats(options.get("stats"));stats<<summary<<'\n';stats.close();require(stats.good(),"write program loader stats");}std::cerr<<"SUMMARY "<<summary<<'\n';return 0;
}
}
#if ZIMDB_RULE_LOADER
#include "serving_reader.inc"
#if ZIMDB_STABLE_BUDGETED
namespace {
StableReadSource stable_sparse_source(const fs::path&path){
    auto reader=std::make_shared<ServingReader>(path.c_str(),8*1024*1024,true,true);
    StableReadSource out;
    out.lookup=[reader](const std::string&key){return reader->lookup(key).first;};
    out.summary=[reader]{const auto&s=reader->rule_stats();return
        "{\"sparse_directory\":"+std::string(reader->sparse_directory()?"true":"false")+
        ",\"page_misses\":"+std::to_string(s.page_misses)+",\"page_hits\":"+std::to_string(s.page_hits)+
        ",\"requested_bytes\":"+std::to_string(s.requested_bytes)+",\"index_nodes_decoded\":"+std::to_string(reader->index_nodes_decoded())+"}";};
    return out;
}
}
#endif
#include "rule_loader.inc"
#endif
#ifndef ZIMDB_PROGRAM_LOAD_LIBRARY
int main(int argc,char**argv){try{
#if ZIMDB_RULE_LOADER
    if(argc>=2&&std::string_view(argv[1])=="rule-view")return rule_view_command(parse_options(argc,argv));
    if(argc>=2&&std::string_view(argv[1])=="rule-load")return rule_load_command(parse_options(argc,argv));
    if(argc>=2&&std::string_view(argv[1])=="rule-read")return rule_read_command(parse_options(argc,argv));
    if(argc>=2&&std::string_view(argv[1])=="rule-fixture-selftest")return rule_fixture_selftest();
#endif
#if ZIMDB_RULE_ALGEBRA
    if(argc>=2&&std::string_view(argv[1])=="rule-selftest")return rule_selftest_command(parse_options(argc,argv));
    if(argc>=2&&std::string_view(argv[1])=="stable-crud")return stable_crud_command(parse_options(argc,argv));
    if(argc>=2&&std::string_view(argv[1])=="stable-recover")return stable_recover_command(parse_options(argc,argv));
#endif
    if(argc>=2&&std::string_view(argv[1])!="build")return zimdb_core_main(argc,argv);
    Options options=parse_options(argc,argv);
#if defined(ZIMDB_NATIVE_STANDALONE_DRIVER)
    // Keep the legacy general-master default; explicitly opt into the checked
    // flat-RR specialization through the original native entrypoint.
    if(options.get("loader")!="program")return zimdb_core_main(argc,argv);
#endif
    if(options.get("zone").empty()||options.get("loader")=="legacy")return zimdb_core_main(argc,argv);
    for(const auto&setting:std::vector<std::pair<std::string,std::string>>{{"page-layout","columnar"},{"index","cow"},{"key-codec","compact"},{"codec","zstd"},{"pool","none"},{"front-code","1"},{"ns-templates","1"},{"nsec3-links","1"}})
        if(options.values.count(setting.first)&&options.get(setting.first)!=setting.second)return zimdb_core_main(argc,argv);
    return program_build(options);
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
#endif
