// A flat-master-file ingestion specialization. Text validation, dictionary
// preparation, partitioning, exception sorting, page splicing and final fsync
// all belong to this command's measured interval. The legacy loader remains
// the fallback for inputs outside the explicitly checked independent-RR profile.
#define main zimdb_core_main
#include "native_zone.cpp"
#undef main
#include <atomic>
#if defined(__GLIBC__)
#include <stdio_ext.h>
#endif
#if defined(__SSE2__)
#include <emmintrin.h>
#endif

namespace {
using File=std::unique_ptr<FILE,int(*)(FILE*)>;
File open_file(const fs::path&p,const char*mode){FILE*f=std::fopen(p.c_str(),mode);syscheck(f,"open load work file");std::setvbuf(f,nullptr,_IOFBF,65536);
#if defined(__GLIBC__)
    // Every scratch stream has one owning task; no FILE is used concurrently.
    __fsetlocking(f,FSETLOCKING_BYCALLER);
#endif
    return File(f,&std::fclose);}
struct InputFd{int fd;explicit InputFd(const fs::path&p):fd(::open(p.c_str(),O_RDONLY)){syscheck(fd>=0,"open load input");}~InputFd(){::close(fd);}};
void pread_exact(int fd,void*bytes,size_t n,uint64_t offset){size_t done=0;while(done<n){ssize_t k=::pread(fd,static_cast<char*>(bytes)+done,n-done,offset+done);if(k<0&&errno==EINTR)continue;syscheck(k>0,"read load range");done+=k;}}
bool space(char c){return c==' '||c=='\t'||c=='\r';}
bool stateless_byte_block(const char*bytes,size_t n){
    size_t p=0;
#if defined(__SSE2__)
    const auto escape=_mm_set1_epi8('\\'),quote=_mm_set1_epi8('"'),open=_mm_set1_epi8('('),close=_mm_set1_epi8(')'),comment=_mm_set1_epi8(';'),zero=_mm_setzero_si128();
    for(;p+16<=n;p+=16){auto x=_mm_loadu_si128(reinterpret_cast<const __m128i*>(bytes+p));auto a=_mm_or_si128(_mm_cmpeq_epi8(x,escape),_mm_cmpeq_epi8(x,quote));auto b=_mm_or_si128(_mm_cmpeq_epi8(x,open),_mm_cmpeq_epi8(x,close));auto c=_mm_or_si128(_mm_cmpeq_epi8(x,comment),_mm_cmpeq_epi8(x,zero));if(_mm_movemask_epi8(_mm_or_si128(a,_mm_or_si128(b,c))))return false;}
#endif
    for(;p<n;++p)if(bytes[p]=='\\'||bytes[p]=='"'||bytes[p]=='('||bytes[p]==')'||bytes[p]==';'||bytes[p]==0)return false;
    return true;
}
uint64_t validate_flat(const char*bytes,size_t n){
    size_t first=0;uint64_t records=0;bool simple=stateless_byte_block(bytes,n);
    while(first<n){
        const char*e=static_cast<const char*>(std::memchr(bytes+first,'\n',n-first));require(e,"flat range lacks line boundary");
        size_t end=e-bytes,p=first;while(p<end&&space(bytes[p]))++p;
        if(p==end||bytes[p]==';'){first=end+1;continue;}
        require(p==first&&bytes[p]!='$',"parallel profile needs explicit owner and no directives");
        size_t a=p;while(p<end&&!space(bytes[p]))++p;
        require(p>a&&bytes[p-1]=='.',"parallel profile needs absolute owner");
        while(p<end&&space(bytes[p]))++p;a=p;
        while(p<end&&bytes[p]>='0'&&bytes[p]<='9')++p;
        require(p>a&&p<end&&space(bytes[p]),"parallel profile needs explicit decimal TTL");
        uint32_t ttl=0;auto number=std::from_chars(bytes+a,bytes+p,ttl);require(number.ec==std::errc{}&&number.ptr==bytes+p,"TTL exceeds uint32");
        while(p<end&&space(bytes[p]))++p;
        require(end-p>=3&&(bytes[p]=='i'||bytes[p]=='I')&&(bytes[p+1]=='n'||bytes[p+1]=='N')&&space(bytes[p+2]),"parallel profile needs explicit IN class");
        bool quote=false;int parens=0;
        if(!simple)for(;p<end;++p){unsigned char c=bytes[p];require(c!=0,"NUL in source");
            if(c=='\\'){require(p+1<end&&bytes[p+1]!='\r',"escaped newline outside parallel profile");++p;continue;}
            if(c=='"'){quote=!quote;continue;}if(quote)continue;
            if(c==';')break;if(c=='(')++parens;if(c==')')require(--parens>=0,"unmatched parenthesis");
        }
        require(!quote&&parens==0,"multiline state outside parallel profile");first=end+1;++records;
    }
    return records;
}
uint64_t parse_bytes(const char*bytes,size_t n,const std::string&origin_text,const std::function<void(const std::string&)>&consume){
#ifdef ZIMDB_USE_SIMDZONE
    std::string origin=name_wire(origin_text);zone_options_t options{};
    options.secondary=true;options.no_includes=true;options.pretty_ttls=true;
    options.origin={static_cast<uint8_t>(origin.size()),reinterpret_cast<const uint8_t*>(origin.data())};
    options.default_ttl=3600;options.default_class=ZONE_CLASS_IN;options.accept.callback=accept_simd_rr;
    auto parser=std::make_unique<zone_parser_t>();auto owner=std::make_unique<zone_name_buffer_t>();auto rdata=std::make_unique<zone_rdata_buffer_t>();
    zone_buffers_t buffers{1,owner.get(),rdata.get()};SimdZoneContext context{&consume,{},nullptr,0,0};context.wire.reserve(kMaxWire);
    // This pinned preview's string frontend does not refill a full token tape
    // like its file frontend. Bound ordinary calls to its normal scan window;
    // an oversized single RR is kept intact rather than truncated.
    std::vector<char>window;size_t first=0;
    while(first<n){size_t end=std::min(n,first+size_t(ZONE_WINDOW_SIZE));
        if(end<n){while(end>first&&bytes[end-1]!='\n')--end;if(end==first){const char*newline=static_cast<const char*>(std::memchr(bytes+first,'\n',n-first));require(newline,"missing complete SIMD record");end=newline-bytes+1;}}
        size_t length=end-first;window.assign(bytes+first,bytes+end);window.resize(length+ZONE_BLOCK_SIZE,0);
        int32_t status=zone_parse_string(parser.get(),&options,&buffers,window.data(),length,&context);
        if(context.error)std::rethrow_exception(context.error);require(status==ZONE_SUCCESS,"partition simd parse failed");first=end;
    }
    return context.records;
#else
    (void)bytes;(void)n;(void)origin_text;(void)consume;require(false,"parallel loader requires simdzone");
    return 0;
#endif
}
// Each bounded block ends at an RR newline. validate_flat proves that resetting
// the parser cannot lose inherited owner/origin/TTL, quote or parenthesis state.
void parse_range(int fd,uint64_t first,uint64_t end,const std::string&origin,const std::function<void(const std::string&)>&consume){
    constexpr size_t window=512*1024;std::vector<char>buffer(window+64);uint64_t offset=first;
    while(offset<end){size_t n=std::min<uint64_t>(window,end-offset);pread_exact(fd,buffer.data(),n,offset);
        if(n<end-offset){while(n&&buffer[n-1]!='\n')--n;require(n,"RR exceeds bounded parallel block");}
        require(n&&buffer[n-1]=='\n',"final source RR lacks newline");
        uint64_t expected=validate_flat(buffer.data(),n);std::memset(buffer.data()+n,0,64);require(parse_bytes(buffer.data(),n,origin,consume)==expected,"parallel parser did not consume every validated RR");offset+=n;
    }
}
std::string line_owner(std::string_view line){size_t p=0;while(p<line.size()&&!space(line[p])&&line[p]!='\n')++p;return std::string(line.substr(0,p));}
uint64_t partition_boundary(int fd,uint64_t target,uint64_t size){
    if(!target||target>=size)return target>=size?size:0;
    // A single owner may span arbitrarily many bounded records. Scan forward
    // with a fixed line buffer instead of rejecting a >512KiB owner group.
    int copy=::dup(fd);syscheck(copy>=0,"duplicate partition descriptor");File input(::fdopen(copy,"rb"),&std::fclose);syscheck(input!=nullptr,"fdopen partition scan");std::setvbuf(input.get(),nullptr,_IOFBF,65536);syscheck(::fseeko(input.get(),target,SEEK_SET)==0,"seek partition scan");std::vector<char>line(512*1024+1);
    if(!std::fgets(line.data(),line.size(),input.get()))return size;
    require(std::strchr(line.data(),'\n'),"source line exceeds bounded partition buffer");
    if(!std::fgets(line.data(),line.size(),input.get()))return size;
    require(std::strchr(line.data(),'\n'),"source line exceeds bounded partition buffer");std::string owner=line_owner(line.data());
    while(true){off_t at=::ftello(input.get());syscheck(at>=0,"partition offset");if(!std::fgets(line.data(),line.size(),input.get())){require(!std::ferror(input.get()),"partition scan read error");return size;}
        require(std::strchr(line.data(),'\n'),"source line exceeds bounded partition buffer");if(line_owner(line.data())!=owner)return at;}
}
struct Shard {uint64_t first=0,end=0,records=0,primary=0,exceptions=0,unique=0,pages=0,primary_spool_bytes=0,copied=0,dirty=0,fast_groups=0;std::string minimum,maximum;fs::path dir;double seconds=0;};
Record known_owner_record(const std::string&key,std::string_view wire){
    size_t owner=wire_name_length(reinterpret_cast<const uint8_t*>(wire.data()),wire.size());
    require(wire.size()-owner>=10,"short canonical shard RR");const auto*h=reinterpret_cast<const uint8_t*>(wire.data()+owner);
    size_t size=(size_t(h[8])<<8)|h[9];require(size==wire.size()-owner-10,"canonical shard RDLENGTH");
    Record r;r.key=key;r.type=(h[0]<<8)|h[1];r.klass=(h[2]<<8)|h[3];r.ttl=(uint32_t(h[4])<<24)|(uint32_t(h[5])<<16)|(uint32_t(h[6])<<8)|h[7];r.rdata.assign(wire.data()+owner+10,size);return r;
}
Record known_body_record(const std::string&key,std::string_view body){
    require(body.size()>=10,"short grouped RR body");const auto*h=reinterpret_cast<const uint8_t*>(body.data());size_t size=(size_t(h[8])<<8)|h[9];require(size==body.size()-10,"grouped RR RDLENGTH");
    Record r;r.key=key;r.type=(h[0]<<8)|h[1];r.klass=(h[2]<<8)|h[3];r.ttl=(uint32_t(h[4])<<24)|(uint32_t(h[5])<<16)|(uint32_t(h[6])<<8)|h[7];r.rdata.assign(body.data()+10,size);return r;
}
#ifndef ZIMDB_PROGRAM_PAGE_BUDGET
#define ZIMDB_PROGRAM_PAGE_BUDGET 0
#endif
#if ZIMDB_PROGRAM_PAGE_BUDGET
static bool program_page_budget_enabled=false;
static uint64_t program_page_expanded_limit=1048576;
static std::atomic<uint64_t> page_budget_input_rows{0},page_budget_symbols{0},page_budget_verified{0};
static std::atomic<uint64_t> page_budget_max_raw{0},page_budget_max_bound{0},page_budget_max_logical{0},page_budget_max_expanded{0};
static void page_budget_peak(std::atomic<uint64_t>&a,uint64_t n){auto old=a.load();while(old<n&&!a.compare_exchange_weak(old,n)){};}
static size_t page_budget_varint(uint64_t n){size_t bytes=1;while(n>=128){n>>=7;++bytes;}return bytes;}
#endif
static size_t program_page_header(){
#if ZIMDB_PROGRAM_PAGE_BUDGET
    if(program_page_budget_enabled)return 116;
#endif
    return 12;
}
static uint64_t program_page_weight(const Record&r,uint32_t flags){
#if ZIMDB_PROGRAM_PAGE_BUDGET
    if(program_page_budget_enabled){
        require(r.key.size()<=kMaxKey,"program budget key bound");
        if(r.load_ns_id!=UINT32_MAX){require(r.type==2&&r.load_ns_members&&r.load_ns_id<65536,"program budget symbolic row");
            // Owner front-code lengths+key, global ID and <=3-byte local ID.
            return r.key.size()+2*page_budget_varint(r.key.size())+page_budget_varint(uint64_t(r.load_ns_id)+1)+3;}
        // Per-row overcharge covers shared owner/definition fields as well as
        // worst-case v3 NSEC3 metadata. It never expands an NS program.
        return 40+r.key.size()+r.rdata.size()+(r.type==2?1:0);
    }
#endif
    return 40+r.key.size()+stored_rdata_size(r,flags);
}
static uint64_t program_page_members(const Record&r){return r.load_ns_id==UINT32_MAX?1:r.load_ns_members;}
struct OutputPages {
    FILE*data;FILE*index;NsPoolBuilder*pool;uint32_t flags;
    std::vector<Record>records;size_t estimate=12;uint64_t unique=0,pages=0;
    std::function<void(const PageIndex&)>account;
    uint64_t logical_members=0,expanded_work=0,budget_rows=0,budget_symbols=0;
    OutputPages(FILE*d,FILE*i,NsPoolBuilder*p,uint32_t f):data(d),index(i),pool(p),flags(f),estimate(program_page_header()){}
    bool group_fits(uint64_t weight,uint64_t members,uint64_t expanded)const{
#if ZIMDB_PROGRAM_PAGE_BUDGET
        if(program_page_budget_enabled)return weight+116<=kPageTarget&&members<=kMaxPage/8&&expanded<=program_page_expanded_limit;
#endif
        return weight+12<=kPageTarget;
    }
    bool group_overflows(uint64_t weight,uint64_t members,uint64_t expanded)const{
        if(estimate+weight>kPageTarget)return true;
#if ZIMDB_PROGRAM_PAGE_BUDGET
        if(program_page_budget_enabled)return logical_members+members>kMaxPage/8||expanded_work+expanded>program_page_expanded_limit;
#endif
        return false;
    }
    void flush(){if(records.empty())return;PageIndex d=write_page_extent(data,records,flags,2,pool);
#if ZIMDB_PROGRAM_PAGE_BUDGET
        if(program_page_budget_enabled){require(last_column_v3_raw_bytes<=estimate&&d.encoded_size<=estimate,"program page raw/stored upper-bound violation");require(d.record_count==logical_members&&logical_members<=kMaxPage/8,"program page logical bound");
            page_budget_input_rows+=budget_rows;page_budget_symbols+=budget_symbols;++page_budget_verified;page_budget_peak(page_budget_max_raw,last_column_v3_raw_bytes);page_budget_peak(page_budget_max_bound,estimate);page_budget_peak(page_budget_max_logical,logical_members);page_budget_peak(page_budget_max_expanded,expanded_work);}
#endif
        if(account)account(d);else write_all(index,&d,sizeof(d));unique+=d.record_count;++pages;records.clear();estimate=program_page_header();logical_members=expanded_work=budget_rows=budget_symbols=0;
    }
    void add(Record r){uint64_t n=program_page_weight(r,flags),m=program_page_members(r),e=40+r.key.size()+stored_rdata_size(r,flags);
        if(!records.empty()&&group_overflows(n,m,e))flush();estimate+=n;
#if ZIMDB_PROGRAM_PAGE_BUDGET
        if(program_page_budget_enabled){require(m&&m<=kMaxPage/8&&e<=program_page_expanded_limit,"single program exceeds logical/expansion budget");logical_members+=m;expanded_work+=e;++budget_rows;if(r.load_ns_id!=UINT32_MAX)++budget_symbols;}
#endif
        require(estimate<=kMaxPage,"parallel page bound");records.push_back(std::move(r));}
};
void build_shard(Shard&s,int fd,const std::string&origin_text,const std::string&origin,uint32_t flags,NsPoolBuilder&pool,NativeRunSorter&exceptions,std::mutex&exception_lock,bool fuse){
    auto start=Clock::now();uint64_t hits_before=literal_ns_fast_hits;fs::create_directories(s.dir/"owner");auto data=open_file(s.dir/"pages.bin","wb");auto index=open_file(s.dir/"index.bin","wb");
    OutputPages output{data.get(),index.get(),&pool,flags};NativeRunSorter owner(s.dir/"owner",1,4);
    File spool(nullptr,&std::fclose);std::unique_ptr<OwnerPrimaryWriter>spool_writer;
    if(!fuse){spool=open_file(s.dir/"primary.bin","wb");spool_writer=std::make_unique<OwnerPrimaryWriter>(spool.get());}
    std::string current,last,previous_wire,cached_owner,cached_key;bool active=false,primary=false,has_last=false,has_pending=false;uint64_t group_count=0;
    Record pending;
    auto emit_wire=[&](const std::string&key,std::string_view wire){
        if(has_pending&&pending.key==key&&previous_wire==wire){require(pending.multiplicity!=UINT64_MAX,"load multiplicity overflow");++pending.multiplicity;return;}
        if(has_pending)output.add(std::move(pending));
        pending=known_body_record(key,wire);previous_wire.assign(wire);has_pending=true;
    };
    auto finish_owner=[&]{if(!active)return;
        if(primary){
            if(!has_last)s.minimum=current;s.maximum=current;
            if(spool_writer)spool_writer->begin_owner(current,group_count);
            owner.finish_owner_body([&](std::string_view wire){if(spool_writer)spool_writer->body(wire);else emit_wire(current,wire);});
            last=current;has_last=true;
        }
        active=false;group_count=0;
    };
    parse_range(fd,s.first,s.end,origin_text,[&](const std::string&wire){
        size_t n=wire_name_length(reinterpret_cast<const uint8_t*>(wire.data()),wire.size());
        if(cached_owner.size()!=n||std::memcmp(cached_owner.data(),wire.data(),n)!=0){cached_owner.assign(wire.data(),n);cached_key=make_key(cached_owner,origin,flags);}const std::string&key=cached_key;
        if(!active||key!=current){finish_owner();current=key;active=true;primary=std::count(key.begin(),key.end(),'\0')<=1&&(!has_last||byte_less(last,key));}
        ++s.records;++group_count;
        if(primary){owner.add({},std::string_view(wire).substr(n));++s.primary;}
        else{std::lock_guard<std::mutex>lock(exception_lock);exceptions.add(key,wire);++s.exceptions;}
    });finish_owner();
    if(spool_writer){spool_writer->flush();s.primary_spool_bytes=spool_writer->bytes();spool.reset();auto input=open_file(s.dir/"primary.bin","rb");OwnerPrimaryReader reader(input.get());while(reader.next())emit_wire(reader.frame().key,reader.frame().wire);}
    if(has_pending)output.add(std::move(pending));output.flush();s.unique=output.unique;s.pages=output.pages;
    syscheck(std::fflush(data.get())==0&&std::fflush(index.get())==0,"flush shard pages");s.seconds=seconds_since(start);s.fast_groups=literal_ns_fast_hits-hits_before;
}
// A physical byte split can occur at a short-name inversion, e.g. textual
// "ai-..." precedes "ai." while the canonical label terminator sorts first.
// Repair only the overlapping head of the next natural run. Removed canonical
// occurrences join the same exact exception merge; untouched extents stay encoded.
uint64_t repair_boundary(Shard&s,const std::string&threshold,const std::string&origin,uint32_t flags,NsPoolBuilder&pool,const NsPoolReader*reader,NativeRunSorter&exceptions){
    if(!s.pages||byte_less(threshold,s.minimum))return 0;
    auto old_index=open_file(s.dir/"index.bin","rb");auto data=open_file(s.dir/"pages.bin","a+b");syscheck(::fseeko(data.get(),0,SEEK_END)==0,"seek repaired shard append");
    auto new_index=open_file(s.dir/"index.repaired.bin","wb");OutputPages head{data.get(),new_index.get(),&pool,flags};InputFd input(s.dir/"pages.bin");
    uint64_t moved=0,removed_unique=0,tail_pages=0;std::string minimum;PageIndex d{};bool untouched=false;
    while(std::fread(&d,sizeof(d),1,old_index.get())==1){
        if(untouched||byte_less(threshold,index_key(d))){
            if(!untouched){head.flush();untouched=true;if(minimum.empty())minimum=index_key(d);}
            write_all(new_index.get(),&d,sizeof(d));++tail_pages;continue;
        }
        Bytes bytes(d.encoded_size);pread_exact(input.fd,bytes.data(),bytes.size(),d.offset);require(d.codec==0&&checksum(bytes.data(),bytes.size())==d.checksum,"boundary extent checksum");
        auto rows=decode_page(bytes,false,true,flags,reader);require(rows.size()==d.record_count,"boundary page count");
        for(auto&r:rows){
            if(!byte_less(threshold,r.key)){std::string wire=record_wire(r,origin,nullptr,flags);for(uint64_t n=0;n<r.multiplicity;++n)exceptions.add(r.key,wire);moved+=r.multiplicity;++removed_unique;}
            else{if(minimum.empty())minimum=r.key;head.add(std::move(r));}
        }
    }
    require(!std::ferror(old_index.get()),"read boundary index");head.flush();
    syscheck(std::fflush(data.get())==0&&std::fflush(new_index.get())==0,"flush boundary repair");old_index.reset();new_index.reset();data.reset();
    fs::rename(s.dir/"index.bin",s.dir/"index.before_boundary_repair.bin");fs::rename(s.dir/"index.repaired.bin",s.dir/"index.bin");
    require(moved<=s.primary&&removed_unique<=s.unique,"boundary accounting underflow");s.primary-=moved;s.exceptions+=moved;s.unique-=removed_unique;s.pages=head.pages+tail_pages;s.minimum=minimum;if(!s.pages)s.maximum.clear();return moved;
}
struct PrimaryCursor {
    const std::vector<Shard>&shards;size_t shard=0;uint64_t page=0;File index{nullptr,&std::fclose};std::unique_ptr<InputFd>data;
    PageIndex current{},next{};bool available=false,has_next=false;const NsPoolReader*pool;uint32_t flags;
    std::vector<Record>decoded;size_t record=0;std::string wire;uint64_t copied=0,dirty=0;
    PrimaryCursor(const std::vector<Shard>&s,const NsPoolReader*p,uint32_t f):shards(s),pool(p),flags(f){advance_descriptor();}
    bool read_descriptor(PageIndex&d){
        while(shard<shards.size()){
            if(!index){index=open_file(shards[shard].dir/"index.bin","rb");data=std::make_unique<InputFd>(shards[shard].dir/"pages.bin");page=0;}
            if(std::fread(&d,sizeof(d),1,index.get())==1){++page;return true;}
            require(!std::ferror(index.get())&&page==shards[shard].pages,"shard index truncated");index.reset();data.reset();++shard;
        }return false;
    }
    // Next fence is obtained without consuming the current data-file owner.
    std::string following_key(){
        off_t at=::ftello(index.get());PageIndex d{};
        if(std::fread(&d,sizeof(d),1,index.get())==1){syscheck(::fseeko(index.get(),at,SEEK_SET)==0,"rewind fence");return index_key(d);}
        require(!std::ferror(index.get()),"read next fence");std::clearerr(index.get());syscheck(::fseeko(index.get(),at,SEEK_SET)==0,"rewind end fence");
        for(size_t j=shard+1;j<shards.size();++j)if(shards[j].pages){auto f=open_file(shards[j].dir/"index.bin","rb");require(std::fread(&d,sizeof(d),1,f.get())==1,"missing next shard fence");return index_key(d);}
        return {};
    }
    void advance_descriptor(){decoded.clear();record=0;wire.clear();available=read_descriptor(current);}
    Bytes extent(){Bytes b(current.encoded_size);pread_exact(data->fd,b.data(),b.size(),current.offset);return b;}
    void decode(){if(!decoded.empty())return;Bytes b=extent();require(current.codec==0&&checksum(b.data(),b.size())==current.checksum,"invalid shard extent");decoded=decode_page(b,false,true,flags,pool);require(decoded.size()==current.record_count&&!decoded.empty()&&decoded.front().key==index_key(current),"decoded shard mismatch");++dirty;record=0;wire=record_wire(decoded[0],origin,nullptr,flags);}
    std::string origin;
    void next_record(){++record;if(record==decoded.size())advance_descriptor();else wire=record_wire(decoded[record],origin,nullptr,flags);}
};
Shard merge_range(const Shard&source,const fs::path&exception_file,const fs::path&directory,const std::string&origin,uint32_t flags,NsPoolBuilder&pool,const Bytes&pool_bytes,const ImageHeader&pool_header,bool splice,bool reuse_dictionary){
    auto start=Clock::now();uint64_t hits_before=literal_ns_fast_hits;fs::create_directories(directory);auto output=open_file(directory/"pages.bin","wb"),index=open_file(directory/"index.bin","wb");
    NsPoolReader reader(pool_bytes.data(),pool_bytes.size(),pool_header,reuse_dictionary?&pool:nullptr);OutputPages writer{output.get(),index.get(),&pool,flags};std::vector<Shard>one{source};PrimaryCursor cursor(one,&reader,flags);cursor.origin=origin;
    auto copy_clean=[&]{writer.flush();
        if(!splice){cursor.decode();for(const auto&r:cursor.decoded)writer.add(r);writer.flush();cursor.advance_descriptor();return;}
        Bytes b=cursor.extent();PageIndex d=cursor.current;off_t offset=::ftello(output.get());syscheck(offset>=0,"range spliced extent offset");d.offset=offset;write_all(output.get(),b.data(),b.size());write_all(index.get(),&d,sizeof(d));writer.unique+=d.record_count;++writer.pages;++cursor.copied;cursor.advance_descriptor();
    };
    auto apply=[&](const std::string&key,const std::string&wire,uint64_t count){
        while(cursor.available){
            if(cursor.decoded.empty()){std::string next=cursor.following_key();if(!next.empty()&&byte_less(next,key)){copy_clean();continue;}cursor.decode();}
            const auto&r=cursor.decoded[cursor.record];bool less=r.key!=key?byte_less(r.key,key):byte_less(cursor.wire,wire);
            if(!less)break;writer.add(r);cursor.next_record();
        }
        Record changed=known_owner_record(key,wire);changed.multiplicity=count;
        if(cursor.available&&cursor.decoded[cursor.record].key==key&&cursor.wire==wire){require(count<=UINT64_MAX-cursor.decoded[cursor.record].multiplicity,"exception multiplicity overflow");changed.multiplicity+=cursor.decoded[cursor.record].multiplicity;cursor.next_record();}
        writer.add(std::move(changed));
    };
    auto input=open_file(exception_file,"rb");std::string key,wire;uint64_t count=0;SortFrame frame;
    while(read_sort_frame(input.get(),frame)){require(!count||!byte_less(frame.key,key)&&(frame.key!=key||!byte_less(frame.wire,wire)),"routed exception order failure");
        if(count&&(frame.key!=key||frame.wire!=wire)){apply(key,wire,count);count=0;}if(!count){key=frame.key;wire=frame.wire;}require(count!=UINT64_MAX,"exception group overflow");++count;}
    if(count)apply(key,wire,count);
    while(cursor.available){if(cursor.decoded.empty())copy_clean();else{while(cursor.available&&!cursor.decoded.empty()){writer.add(cursor.decoded[cursor.record]);cursor.next_record();}}}writer.flush();
    syscheck(std::fflush(output.get())==0&&std::fflush(index.get())==0,"flush merged range");Shard result;result.dir=directory;result.pages=writer.pages;result.unique=writer.unique;result.copied=cursor.copied;result.dirty=cursor.dirty;result.seconds=seconds_since(start);result.fast_groups=literal_ns_fast_hits-hits_before;return result;
}
int parallel_build(const Options&options){
    auto start=Clock::now();auto io_before=process_io();fs::path input=options.need("zone"),out=options.need("out"),work=options.need("work");
    require(!fs::exists(out)&&(!fs::exists(work)||fs::is_empty(work)),"parallel output/work must be fresh");fs::create_directories(work);fs::create_directories(out.parent_path());
    unsigned workers=std::stoul(options.get("normalize-workers","8")),parts=16;require(workers>=1&&workers<=16,"parallel worker bound");
    bool fuse=options.get("fused-primary","1")=="1",splice=options.get("splice-clean","1")=="1",reuse_dictionary=options.get("reuse-build-dictionary","1")=="1";std::string origin_text=options.need("origin"),origin=name_wire(origin_text);
    uint32_t flags=kFrontFlag|kCowIndexFlag|kCompactKeyFlag|kRrsetPageFlag|kNsPoolFlag|kColumnPageFlag|kNsTemplateFlag|kNsec3PageLinkFlag;
    InputFd source(input);struct stat before{},after{};syscheck(::fstat(source.fd,&before)==0&&before.st_size>0,"stat source");
    auto seed_start=Clock::now();NsPoolBuilder pool(65536);std::vector<Record>seed;size_t estimate=12;std::string seed_key;
    auto flush_seed=[&]{if(seed.empty())return;std::sort(seed.begin(),seed.end(),[&](const Record&a,const Record&b){if(a.key!=b.key)return byte_less(a.key,b.key);return byte_less(record_wire(a,origin,nullptr,flags),record_wire(b,origin,nullptr,flags));});encode_page(seed,false,true,flags,&pool);seed.clear();estimate=12;};
    uint64_t seed_end=partition_boundary(source.fd,std::min<uint64_t>(16*1024*1024,before.st_size),before.st_size);
    parse_range(source.fd,0,seed_end,origin_text,[&](const std::string&wire){Record r=record_from_wire(wire,origin,flags);size_t n=40+r.key.size()+stored_rdata_size(r,flags);if(!seed.empty()&&estimate+n>kPageTarget)flush_seed();estimate+=n;seed.push_back(std::move(r));});flush_seed();pool.freeze();pool.prepare_literal_groups();double seed_seconds=seconds_since(seed_start);
    std::vector<Shard>shards(parts);uint64_t last=0;
    for(unsigned j=0;j<parts;++j){auto&s=shards[j];s.first=last;s.end=j+1==parts?before.st_size:partition_boundary(source.fd,uint64_t(before.st_size)*(j+1)/parts,before.st_size);require(s.end>=s.first,"nonmonotone byte partitions");last=s.end;s.dir=work/("shard_"+std::to_string(j));}
    fs::create_directories(work/"exceptions");NativeRunSorter exceptions(work/"exceptions",4,4);std::mutex exception_lock;std::atomic<unsigned>job{0};std::exception_ptr error;std::mutex error_lock;
    auto worker_start=Clock::now();std::vector<std::thread>threads;
    try{for(unsigned t=0;t<workers;++t)threads.emplace_back([&]{try{for(unsigned j;(j=job.fetch_add(1))<parts;)build_shard(shards[j],source.fd,origin_text,origin,flags,pool,exceptions,exception_lock,fuse);}catch(...){std::lock_guard<std::mutex>l(error_lock);if(!error)error=std::current_exception();}});}
    catch(...){for(auto&t:threads)if(t.joinable())t.join();throw;}
    for(auto&t:threads)t.join();if(error)std::rethrow_exception(error);double worker_seconds=seconds_since(worker_start);
    // Serialize the immutable pool once for serial decoding during boundary and
    // exception repair. Its preparation remains inside end-to-end T_build.
    auto pool_file=open_file(work/"pool.bin","w+b");ImageHeader pool_header{};write_all(pool_file.get(),&pool_header,sizeof(pool_header));NsPoolMeta pool_meta=pool.write(pool_file.get());
    std::memcpy(pool_header.reserved+sizeof(CowIndexMeta),&pool_meta,sizeof(pool_meta));off_t pool_size=::ftello(pool_file.get());syscheck(std::fflush(pool_file.get())==0,"flush merge pool");
    Bytes pool_bytes(pool_size);pread_exact(::fileno(pool_file.get()),pool_bytes.data(),pool_bytes.size(),0);NsPoolReader pool_reader(pool_bytes.data(),pool_bytes.size(),pool_header,reuse_dictionary?&pool:nullptr);
    uint64_t occurrences=0,primary=0,exception_count=0,spool_bytes=0,boundary_moved=0;std::string last_key;bool has_key=false;auto boundary_start=Clock::now();
    for(auto&s:shards){if(has_key)boundary_moved+=repair_boundary(s,last_key,origin,flags,pool,&pool_reader,exceptions);if(s.pages){require(!has_key||byte_less(last_key,s.minimum),"boundary repair did not restore monotonicity");last_key=s.maximum;has_key=true;}}
    double boundary_seconds=seconds_since(boundary_start);
    for(const auto&s:shards){occurrences+=s.records;primary+=s.primary;exception_count+=s.exceptions;spool_bytes+=s.primary_spool_bytes;
    }
    stage("partition_encode_complete",seconds_since(start),"\"primary_occurrences\":"+std::to_string(primary)+",\"exception_occurrences\":"+std::to_string(exception_count));
    auto merge_start=Clock::now();exceptions.finish_runs();exceptions.prepare_merges();
    // Deterministic canonical-key ranges, not worker completion order, own all
    // exception records. This parallelizes dirty-page repair without sharing
    // decoder caches or splitting an owner's occurrence multiset.
    std::vector<unsigned>active;for(unsigned j=0;j<parts;++j)if(shards[j].pages)active.push_back(j);if(active.empty())active.push_back(0);
    std::vector<File>routed;for(unsigned j=0;j<parts;++j)routed.push_back(open_file(work/("exceptions_"+std::to_string(j)+".bin"),"wb"));
    size_t range=0;uint64_t routed_count=0;exceptions.final_merge([&](const SortFrame&frame){while(range+1<active.size()&&!byte_less(frame.key,shards[active[range+1]].minimum))++range;write_sort_frame(routed[active[range]].get(),frame.key,frame.wire);++routed_count;});
    require(routed_count==exception_count,"exception routing lost occurrences");for(auto&f:routed){syscheck(std::fflush(f.get())==0,"flush routed exceptions");f.reset();}
    double route_seconds=seconds_since(merge_start);std::vector<Shard>merged(parts);job=0;error=nullptr;threads.clear();auto repair_start=Clock::now();
    try{for(unsigned t=0;t<workers;++t)threads.emplace_back([&]{try{for(unsigned j;(j=job.fetch_add(1))<parts;)merged[j]=merge_range(shards[j],work/("exceptions_"+std::to_string(j)+".bin"),work/("merged_"+std::to_string(j)),origin,flags,pool,pool_bytes,pool_header,splice,reuse_dictionary);}catch(...){std::lock_guard<std::mutex>l(error_lock);if(!error)error=std::current_exception();}});}
    catch(...){for(auto&t:threads)if(t.joinable())t.join();throw;}
    for(auto&t:threads)t.join();if(error)std::rethrow_exception(error);double parallel_repair_seconds=seconds_since(repair_start);uint64_t copied_pages=0,dirty_pages=0;
    auto concatenate_start=Clock::now();
    fs::path temporary=out;temporary+=".tmp."+std::to_string(::getpid());int final_fd=::open(temporary.c_str(),O_CREAT|O_EXCL|O_RDWR,0644);syscheck(final_fd>=0,"create final load image");
    File output(::fdopen(final_fd,"w+b"),&std::fclose);syscheck(output!=nullptr,"fdopen final load image");std::setvbuf(output.get(),nullptr,_IOFBF,65536);
    ImageHeader header{};std::memcpy(header.magic,"ZIMDNS1\0",8);header.version=kVersion;header.flags=flags;header.occurrences=occurrences;header.page_target=kPageTarget;header.requested_codec=2;header.origin_length=origin.size();header.header_size=sizeof(header);std::memcpy(header.origin,origin.data(),origin.size());write_all(output.get(),&header,sizeof(header));
    CowStore store(output.get());CowSequenceBuilder tree(store);std::string previous_fence;bool first_fence=true;
    for(const auto&s:merged){auto entries=open_file(s.dir/"index.bin","rb");InputFd data(s.dir/"pages.bin");PageIndex d{};uint64_t pages=0,unique=0;
        while(std::fread(&d,sizeof(d),1,entries.get())==1){std::string fence=index_key(d);require(first_fence||!byte_less(fence,previous_fence),"merged range order failure");first_fence=false;previous_fence=std::move(fence);Bytes bytes(d.encoded_size);pread_exact(data.fd,bytes.data(),bytes.size(),d.offset);off_t offset=::ftello(output.get());syscheck(offset>=0,"final extent offset");d.offset=offset;write_all(output.get(),bytes.data(),bytes.size());tree.add(d);++pages;unique+=d.record_count;}
        require(!std::ferror(entries.get())&&pages==s.pages&&unique==s.unique,"merged range count failure");header.page_count+=pages;header.unique_records+=unique;copied_pages+=s.copied;dirty_pages+=s.dirty;
    }
    NsPoolMeta final_pool=pool.write(output.get());std::memcpy(header.reserved+sizeof(CowIndexMeta),&final_pool,sizeof(final_pool));store.snapshot(header,tree.finish());double concatenate_seconds=seconds_since(concatenate_start);
    syscheck(::fseeko(output.get(),0,SEEK_SET)==0,"seek final header");write_all(output.get(),&header,sizeof(header));syscheck(std::fflush(output.get())==0,"flush final image");double merge_seconds=seconds_since(merge_start);
    syscheck(::fstat(source.fd,&after)==0&&same_delta_file(before,after),"source changed during load");auto sync_start=Clock::now();syscheck(::fsync(final_fd)==0,"fsync final load image");output.reset();syscheck(::link(temporary.c_str(),out.c_str())==0,"publish final load image");syscheck(::unlink(temporary.c_str())==0,"remove final temporary");sync_directory(out.parent_path());double sync_seconds=seconds_since(sync_start);
    rusage usage{};getrusage(RUSAGE_SELF,&usage);
    std::string summary="{\"status\":\"BUILT_PENDING_EXTERNAL_VALIDATION\",\"algorithm\":\"flat_partition_fused_primary_compressed_page_splice\",\"normalization_workers\":"+std::to_string(workers)+",\"fixed_partitions\":16,\"fused_primary\":"+(fuse?"true":"false")+",\"view_intern\":"+std::to_string(ZIMDB_VIEW_INTERN)+",\"rr_occurrences\":"+std::to_string(occurrences)+",\"unique_rrs\":"+std::to_string(header.unique_records)+",\"primary_occurrences\":"+std::to_string(primary)+",\"exception_occurrences\":"+std::to_string(exception_count)+",\"copied_compressed_pages\":"+std::to_string(copied_pages)+",\"dirty_decoded_pages\":"+std::to_string(dirty_pages)+",\"pages\":"+std::to_string(header.page_count)+",\"primary_spool_bytes\":"+std::to_string(spool_bytes)+",\"image_bytes\":"+std::to_string(fs::file_size(out))+",\"seed_seconds\":"+std::to_string(seed_seconds)+",\"worker_seconds\":"+std::to_string(worker_seconds)+",\"merge_seconds\":"+std::to_string(merge_seconds)+",\"fsync_seconds\":"+std::to_string(sync_seconds)+",\"total_seconds\":"+std::to_string(seconds_since(start))+",\"self_hwm_kib\":"+std::to_string(usage.ru_maxrss)+"}";
    summary.pop_back();summary+=",\"boundary_repair_occurrences\":"+std::to_string(boundary_moved)+",\"boundary_repair_seconds\":"+std::to_string(boundary_seconds)+"}";
    summary.pop_back();summary+=",\"splice_clean\":"+(splice?std::string("true"):std::string("false"))+",\"exception_route_seconds\":"+std::to_string(route_seconds)+",\"parallel_repair_seconds\":"+std::to_string(parallel_repair_seconds)+",\"concatenate_seconds\":"+std::to_string(concatenate_seconds)+"}";
    uint64_t fast_groups=0;for(const auto&s:shards)fast_groups+=s.fast_groups;for(const auto&s:merged)fast_groups+=s.fast_groups;
    summary.pop_back();summary+=",\"literal_ns_fastpath\":"+(ZIMDB_LITERAL_NS_FASTPATH?std::string("true"):std::string("false"))+",\"literal_ns_fast_groups\":"+std::to_string(fast_groups)+"}";
    summary.pop_back();summary+=",\"reuse_build_dictionary\":"+(reuse_dictionary?std::string("true"):std::string("false"))+"}";
    if(!options.get("stats").empty()){std::ofstream f(options.get("stats"));f<<summary<<'\n';f.close();require(f.good(),"write parallel stats");}std::cerr<<"SUMMARY "<<summary<<'\n';return 0;
}
}
#ifndef ZIMDB_PARALLEL_LOAD_LIBRARY
int main(int argc,char**argv){try{Options o=parse_options(argc,argv);require(o.command=="build","parallel loader implements build only");return parallel_build(o);}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
#endif
