// Exact physical-byte selection in a stated finite, fixed-dictionary family.
// It is not an optimum over arbitrary encodings or different global dictionaries.
class RefineMapping {
public:
    explicit RefineMapping(const fs::path&p){fd=::open(p.c_str(),O_RDONLY);syscheck(fd>=0,"refine open");
        struct stat s{};syscheck(::fstat(fd,&s)==0,"refine stat");size=s.st_size;
        void*v=::mmap(nullptr,size,PROT_READ,MAP_PRIVATE,fd,0);syscheck(v!=MAP_FAILED,"refine mmap");data=static_cast<const uint8_t*>(v);}
    ~RefineMapping(){if(data)::munmap(const_cast<uint8_t*>(data),size);if(fd>=0)::close(fd);}
    RefineMapping(const RefineMapping&)=delete;
    const uint8_t*data=nullptr;uint64_t size=0;int fd=-1;
};

Bytes refine_container(const Bytes&c,bool recompress_three){
    auto streams=js_streams(c);size_t p=16;
    struct D{uint32_t raw,stored,codec;uint64_t sum;};std::array<D,5>d{};
    for(auto&v:d){v.raw=get32(c.data(),c.size(),p);v.stored=get32(c.data(),c.size(),p);
        v.codec=get32(c.data(),c.size(),p);v.sum=get64(c.data(),c.size(),p);}
    std::array<Bytes,5>parts;std::array<uint32_t,5>codecs{};
    for(size_t i=0;i<5;++i){parts[i].assign(c.begin()+p,c.begin()+p+d[i].stored);codecs[i]=d[i].codec;p+=d[i].stored;
        if(i==4)continue; // opaque fixed in the declared family
        if(streams[i].size()<parts[i].size()){parts[i]=streams[i];codecs[i]=0;}
        if(streams[i].empty())continue;
        for(int level:{3,9}){if(level==3&&!recompress_three)continue;
            Bytes z(ZSTD_compressBound(streams[i].size()));auto n=independent_zstd_compress(z.data(),z.size(),streams[i].data(),streams[i].size(),level);
            require(!ZSTD_isError(n),"refine frame compression");z.resize(n);
            if(z.size()<parts[i].size()){parts[i]=std::move(z);codecs[i]=2;}}
    }
    require(p==c.size(),"refine trailing frame bytes");Bytes out(c.begin(),c.begin()+16);
    for(size_t i=0;i<5;++i){put32(out,d[i].raw);put32(out,parts[i].size());put32(out,codecs[i]);put64(out,d[i].sum);}
    for(auto&v:parts)out.insert(out.end(),v.begin(),v.end());require(out.size()<=c.size(),"refine frame dominance");return out;
}

bool refine_record_less(const Record&a,const Record&b){
    if(a.key!=b.key)return byte_less(a.key,b.key);if(a.type!=b.type)return a.type<b.type;
    if(a.klass!=b.klass)return a.klass<b.klass;if(a.ttl!=b.ttl)return a.ttl<b.ttl;return byte_less(a.rdata,b.rdata);
}
bool refine_same_value(const Record&a,const Record&b){return a.key==b.key&&a.type==b.type&&a.klass==b.klass&&a.ttl==b.ttl&&a.rdata==b.rdata;}
std::vector<Record>refine_counter(std::vector<Record>v){
    std::sort(v.begin(),v.end(),refine_record_less);std::vector<Record>out;out.reserve(v.size());
    for(auto&r:v){if(!out.empty()&&refine_same_value(out.back(),r)){
        require(r.multiplicity<=UINT64_MAX-out.back().multiplicity,"refine multiplicity overflow");out.back().multiplicity+=r.multiplicity;
    }else out.push_back(std::move(r));}return out;
}
void refine_equal(const std::vector<Record>&a,const std::vector<Record>&b){auto x=refine_counter(a),y=refine_counter(b);
    require(x.size()==y.size(),"refine Counter cardinality");for(size_t i=0;i<x.size();++i)
        require(refine_same_value(x[i],y[i])&&x[i].multiplicity==y[i].multiplicity,"refine exact Counter mismatch");}

// Existing algorithm's frequency-ranked local references, now a guarded native
// candidate. Exchange argument minimizes sum usage[id]*varint_length(id+1),
// not Zstd size; the physical-byte selector must still decide whether to use it.
Bytes refine_rank_local(const Bytes&c){
    auto s=js_streams(c);size_t p=4;uint32_t count=get32(c.data(),c.size(),p),groups=get32(c.data(),c.size(),p),defs=get32(c.data(),c.size(),p);
    if(defs<2)return c;
    std::vector<std::pair<uint64_t,uint64_t>>refs;std::vector<uint64_t>uses(defs,0);p=0;
    for(uint32_t i=0;i<groups;++i){auto global=get_varint(s[1].data(),s[1].size(),p),local=get_varint(s[1].data(),s[1].size(),p);
        require(local<=defs,"refine local ID range");if(local)++uses[local-1];refs.push_back({global,local});}
    require(p==s[1].size(),"refine reference framing");std::vector<uint32_t>order(defs),ids(defs);
    for(uint32_t i=0;i<defs;++i)order[i]=i;
    std::stable_sort(order.begin(),order.end(),[&](uint32_t a,uint32_t b){return uses[a]>uses[b];});
    bool changed=false;for(uint32_t i=0;i<defs;++i){ids[order[i]]=i;changed|=order[i]!=i;}if(!changed)return c;
    struct Segment{Bytes meta,residual,opaque;};std::vector<Segment>segments;size_t mp=0,rp=0,op=0;
    for(uint32_t i=0;i<defs;++i){size_t m0=mp,r0=rp,o0=op;auto members=get_varint(s[2].data(),s[2].size(),mp);
        for(uint64_t j=0;j<members;++j){auto type=get16(s[2].data(),s[2].size(),mp);(void)get16(s[2].data(),s[2].size(),mp);
            (void)get32(s[2].data(),s[2].size(),mp);(void)get_varint(s[2].data(),s[2].size(),mp);auto len=get_varint(s[2].data(),s[2].size(),mp);
            if(type==2){auto ref=get_varint(s[2].data(),s[2].size(),mp);if(!ref)rp+=len;}
            else if(type==46){auto prefix=get_varint(s[2].data(),s[2].size(),mp);require(prefix<=len,"refine RRSIG prefix");mp+=prefix;op+=len-prefix;}
            else if(type==43){require(len>=4,"refine DS prefix");mp+=4;op+=len-4;}
            else if(type==50){auto ref=get_varint(s[2].data(),s[2].size(),mp);if(ref){(void)get_varint(s[2].data(),s[2].size(),mp);require(len>=20,"refine NSEC3 hash");rp+=len-20;}else rp+=len;}
            else rp+=len;
            require(mp<=s[2].size()&&rp<=s[3].size()&&op<=s[4].size(),"refine definition span");
        }
        segments.push_back({Bytes(s[2].begin()+m0,s[2].begin()+mp),Bytes(s[3].begin()+r0,s[3].begin()+rp),Bytes(s[4].begin()+o0,s[4].begin()+op)});
    }
    require(mp==s[2].size()&&rp==s[3].size()&&op==s[4].size(),"refine definition framing");
    s[1].clear();for(auto&r:refs){put_varint(s[1],r.first);put_varint(s[1],r.second?uint64_t(ids[r.second-1])+1:0);}
    s[2].clear();s[3].clear();s[4].clear();for(auto id:order){auto&v=segments[id];s[2].insert(s[2].end(),v.meta.begin(),v.meta.end());
        s[3].insert(s[3].end(),v.residual.begin(),v.residual.end());s[4].insert(s[4].end(),v.opaque.begin(),v.opaque.end());}
    return js_container(s,count,groups,defs,true);
}

struct RefinePage{Bytes full,codec_only,rules_only;PageIndex source{};uint64_t occurrences=0;uint32_t winner=0,invalid_mask=0;};
class RefineContext {
public:
    RefineContext(const fs::path&p,const RefineMapping&m,const std::vector<std::string>&entries)
     :im(p),mapping(m),reader(m.data,im.committed_bytes(),im.header()),both(65536,true),groups(65536,true),targets(65536,true){
        for(size_t id=0;id<entries.size();++id){const auto&e=entries[id];both.remember_existing(id,e);
            if(e[0]=='S')groups.remember_existing(id,e);else if(e[0]=='T')targets.remember_existing(id,e);}}
    RefinePage page(size_t rank){
        RefinePage r;r.source=im.index(rank);auto&ix=r.source;
        require(ix.codec==0&&ix.encoded_size==ix.decoded_size,"refine requires outer codec0");
        Bytes original(mapping.data+ix.offset,mapping.data+ix.offset+ix.encoded_size);
        require(checksum(original.data(),original.size())==ix.checksum,"refine source checksum");
        auto records=im.page(rank);for(auto&v:records)r.occurrences+=v.multiplicity;
        r.codec_only=refine_container(original,true);r.full=r.codec_only;r.rules_only=original;
        auto consider=[&](const Bytes&c,uint32_t policy){if(c.size()<r.rules_only.size())r.rules_only=c;
            auto better=refine_container(c,false);if(better.size()<r.full.size()){r.full=std::move(better);r.winner=policy;}};
        auto consider_rank=[&](const Bytes&c,uint32_t policy,uint32_t bit){
            try{auto ranked=refine_rank_local(c);if(ranked!=c)consider(ranked,policy);}
            catch(const std::runtime_error&e){std::string s=e.what();
                if(s=="selection decoded page bound"||s=="selection container bound"){
                    r.invalid_mask|=uint32_t{1}<<bit;return;}throw;}};
        consider_rank(original,1,4);
        NsPoolBuilder*policies[4]={&both,&groups,&targets,nullptr};
        for(size_t k=0;k<4;++k){Bytes c;
            try{c=encode_column_page_v3(records,true,im.header().flags,policies[k]);}
            catch(const std::runtime_error&e){std::string s=e.what();
                if(s=="column decoded streams exceed page bound"||s=="column container exceeds page bound"){
                    r.invalid_mask|=uint32_t{1}<<k;continue;}throw;}
            consider(c,2+2*k);consider_rank(c,3+2*k,5+k);
        }
        require(r.full.size()<=r.codec_only.size()&&r.full.size()<=r.rules_only.size()&&r.full.size()<=original.size(),"refine page dominance");
        for(const auto*v:{&r.full,&r.codec_only,&r.rules_only}){auto decoded=decode_column_page_v3(*v,true,im.header().flags,&reader);
            require(decoded.size()==records.size(),"refine record count changed");refine_equal(records,decoded);}
        return r;
    }
    Image im;const RefineMapping&mapping;NsPoolReader reader;NsPoolBuilder both,groups,targets;
};

class RefineWorkers {
public:
    RefineWorkers(size_t n,const fs::path&p,const RefineMapping&m,const std::vector<std::string>&entries){
        for(size_t i=0;i<n;++i)contexts.push_back(std::make_unique<RefineContext>(p,m,entries));
        for(size_t i=0;i<n;++i)workers.emplace_back([this,i]{while(true){std::function<void(RefineContext&)>job;
            {std::unique_lock<std::mutex>lock(mutex);ready.wait(lock,[&]{return stopped||!jobs.empty();});
             if(stopped&&jobs.empty())return;job=std::move(jobs.front());jobs.pop_front();}job(*contexts[i]);}});
    }
    ~RefineWorkers(){{std::lock_guard<std::mutex>lock(mutex);stopped=true;}ready.notify_all();for(auto&t:workers)if(t.joinable())t.join();}
    std::future<RefinePage>submit(size_t rank){auto task=std::make_shared<std::packaged_task<RefinePage(RefineContext&)>>(
        [rank](RefineContext&c){return c.page(rank);});auto f=task->get_future();
        {std::lock_guard<std::mutex>lock(mutex);jobs.emplace_back([task](RefineContext&c){(*task)(c);});}ready.notify_one();return f;}
private:
    std::vector<std::unique_ptr<RefineContext>>contexts;std::vector<std::thread>workers;std::mutex mutex;
    std::condition_variable ready;bool stopped=false;std::deque<std::function<void(RefineContext&)>>jobs;
};

class RefineOutput {
public:
    RefineOutput(const fs::path&p,const ImageHeader&source):path(p),file(open(p)),store(file.get()),builder(store),h(source){
        std::memset(h.reserved,0,sizeof(h.reserved));h.page_count=h.unique_records=h.occurrences=0;write_all(file.get(),&h,sizeof(h));}
    static std::unique_ptr<FILE,int(*)(FILE*)>open(const fs::path&p){require(!fs::exists(p),"refine output exists");
        if(!p.parent_path().empty())fs::create_directories(p.parent_path());return js_open(p,"w+b");}
    void page(const RefinePage&r,const Bytes&bytes){PageIndex ix=r.source;ix.offset=::ftello(file.get());
        ix.encoded_size=ix.decoded_size=bytes.size();ix.codec=0;ix.checksum=checksum(bytes.data(),bytes.size());
        write_all(file.get(),bytes.data(),bytes.size());builder.add(ix);page_bytes+=bytes.size();++h.page_count;
        h.unique_records+=ix.record_count;h.occurrences+=r.occurrences;}
    void pool(const RefineMapping&source,const NsPoolMeta&old,bool optimize){
        pool_meta=old;pool_meta.stored_bytes=0;std::vector<NsPoolBlock>dir;
        for(size_t k=0;k<old.blocks;++k){NsPoolBlock b{};std::memcpy(&b,source.data+old.directory_offset+k*sizeof(b),sizeof(b));
            Bytes stored(source.data+b.offset,source.data+b.offset+b.encoded_size);
            if(optimize){Bytes raw(b.decoded_size);
                if(b.codec==0){require(stored.size()==raw.size(),"refine pool raw length");raw=stored;}
                else{auto n=ZSTD_decompress(raw.data(),raw.size(),stored.data(),stored.size());require(!ZSTD_isError(n)&&n==raw.size(),"refine pool decode");}
                require(checksum(raw.data(),raw.size())==b.checksum,"refine pool checksum");
                if(raw.size()<stored.size()){stored=raw;b.codec=0;}
                for(int level:{3,9}){Bytes z(ZSTD_compressBound(raw.size()));auto n=independent_zstd_compress(z.data(),z.size(),raw.data(),raw.size(),level);
                    require(!ZSTD_isError(n),"refine pool encode");z.resize(n);if(z.size()<stored.size()){stored=std::move(z);b.codec=2;}}}
            require(stored.size()<=b.encoded_size,"refine pool dominance");b.offset=::ftello(file.get());b.encoded_size=stored.size();
            write_all(file.get(),stored.data(),stored.size());pool_meta.stored_bytes+=stored.size();dir.push_back(b);
        }
        pool_meta.directory_offset=::ftello(file.get());pool_meta.directory_checksum=checksum(reinterpret_cast<const uint8_t*>(dir.data()),dir.size()*sizeof(NsPoolBlock));
        write_all(file.get(),dir.data(),dir.size()*sizeof(NsPoolBlock));pool_meta.stored_bytes+=dir.size()*sizeof(NsPoolBlock);
    }
    void finish(){store.snapshot(h,builder.finish());std::memcpy(h.reserved+sizeof(CowIndexMeta),&pool_meta,sizeof(pool_meta));
        syscheck(::fseeko(file.get(),0,SEEK_SET)==0,"refine header seek");write_all(file.get(),&h,sizeof(h));
        syscheck(std::fflush(file.get())==0&&::fsync(::fileno(file.get()))==0,"refine sync");bytes=fs::file_size(path);
        require(bytes==sizeof(ImageHeader)+store.created_bytes+page_bytes+pool_meta.stored_bytes,"refine physical accounting");}
    fs::path path;std::unique_ptr<FILE,int(*)(FILE*)>file;CowStore store;CowSequenceBuilder builder;
    ImageHeader h;NsPoolMeta pool_meta{};uint64_t page_bytes=0,bytes=0;
};

int joint_refine_command(const Options&o){
    auto began=Clock::now();Image im(o.need("image"));uint32_t mask=kCowIndexFlag|kNsPoolFlag|kColumnPageFlag|kNsec3PageLinkFlag|kCompactKeyFlag|kFrontFlag;
    require((im.header().flags&mask)==mask,"refine requires front-coded cow v3 NS image");
    uint64_t first=std::stoull(o.get("page-start","0")),n=std::stoull(o.get("page-count",std::to_string(im.header().page_count)));
    require(first<im.header().page_count&&n&&n<=im.header().page_count-first,"refine page window");
    auto threads=std::stoull(o.get("threads","1"));require(threads&&threads<=32,"refine thread bound");
    RefineMapping mapping(im.data_path());NsPoolReader pool(mapping.data,im.committed_bytes(),im.header());auto oldpool=pool.meta();
    std::vector<std::string>entries;for(uint32_t id=0;id<oldpool.entries;++id)entries.push_back(pool.lookup(id));
    RefineOutput full(o.need("out"),im.header());std::unique_ptr<RefineOutput>codec,rules;
    if(o.values.count("ablation-prefix")){auto p=o.need("ablation-prefix");codec=std::make_unique<RefineOutput>(p+".codec_only.zim",im.header());
        rules=std::make_unique<RefineOutput>(p+".rules_only.zim",im.header());}
    std::unique_ptr<std::ofstream>certificate;if(o.values.count("certificate")){certificate=std::make_unique<std::ofstream>(o.need("certificate"));
        require(certificate->good(),"refine certificate open");*certificate<<"page,source_bytes,codec_only_bytes,rules_only_bytes,full_bytes,winner_policy,records,occurrences,invalid_mask\n";}
    uint64_t source_pages=0,codec_pages=0,rules_pages=0,invalid=0;std::array<uint64_t,10>winners{};
    {RefineWorkers workers(threads,im.data_path(),mapping,entries);std::deque<std::future<RefinePage>>pending;uint64_t submitted=0,completed=0;
     while(completed<n){while(submitted<n&&pending.size()<2*threads)pending.push_back(workers.submit(first+submitted++));
        auto r=pending.front().get();pending.pop_front();full.page(r,r.full);if(codec)codec->page(r,r.codec_only);if(rules)rules->page(r,r.rules_only);
        source_pages+=r.source.encoded_size;codec_pages+=r.codec_only.size();rules_pages+=r.rules_only.size();++winners[r.winner];invalid+=r.invalid_mask!=0;
        if(certificate)*certificate<<first+completed<<','<<r.source.encoded_size<<','<<r.codec_only.size()<<','<<r.rules_only.size()<<','<<r.full.size()<<','
            <<r.winner<<','<<r.source.record_count<<','<<r.occurrences<<','<<r.invalid_mask<<'\n';
        ++completed;if(completed%4096==0)std::cerr<<"REFINE "<<completed<<'/'<<n<<" pages "<<seconds_since(began)<<" seconds\n";
     }}
    full.pool(mapping,oldpool,true);full.finish();if(codec){codec->pool(mapping,oldpool,true);codec->finish();rules->pool(mapping,oldpool,false);rules->finish();
        require(codec->store.created_bytes==full.store.created_bytes&&rules->store.created_bytes==full.store.created_bytes,"refine metadata invariance");}
    if(certificate){certificate->flush();require(certificate->good(),"refine certificate write");}
    bool whole=first==0&&n==im.header().page_count;uint64_t oldbytes=fs::file_size(im.data_path());
    uint64_t oldother=whole?oldbytes-source_pages-oldpool.stored_bytes:0;
    std::cout<<"{\"status\":\"PACKED_PENDING_EXTERNAL_VALIDATION\",\"scope\":"<<json_string(whole?"WHOLE_IMAGE":"PAGE_WINDOW")
      <<",\"source_bytes\":"<<oldbytes<<",\"image_bytes\":"<<full.bytes<<",\"page_count\":"<<n<<",\"occurrences\":"<<full.h.occurrences
      <<",\"records\":"<<full.h.unique_records<<",\"source_page_bytes\":"<<source_pages<<",\"page_bytes\":"<<full.page_bytes
      <<",\"codec_only_page_bytes\":"<<codec_pages<<",\"rules_only_page_bytes\":"<<rules_pages<<",\"old_pool_bytes\":"<<oldpool.stored_bytes
      <<",\"pool_bytes\":"<<full.pool_meta.stored_bytes<<",\"old_other_bytes\":"<<oldother<<",\"new_other_bytes\":"<<sizeof(ImageHeader)+full.store.created_bytes
      <<",\"index_bytes\":"<<full.store.created_bytes<<",\"codec_only_image_bytes\":"<<(codec?codec->bytes:0)<<",\"rules_only_image_bytes\":"<<(rules?rules->bytes:0)
      <<",\"winner_counts\":[";for(size_t i=0;i<10;++i){if(i)std::cout<<',';std::cout<<winners[i];}
    std::cout<<"],\"capacity_rejected_pages\":"<<invalid<<",\"levels\":[3,9],\"zstd_version\":"<<json_string(ZSTD_versionString())
      <<",\"seconds\":"<<seconds_since(began)<<"}\n";return 0;
}

int joint_verify_command(const Options&o){Image a(o.need("image")),b(o.need("other"));
    require(a.origin()==b.origin()&&a.header().page_count==b.header().page_count,"verify input/page identity");uint64_t occurrences=0,records=0;
    for(size_t p=0;p<a.header().page_count;++p){auto x=a.page(p),y=b.page(p);refine_equal(x,y);require(x.size()==y.size(),"verify cardinality");
        for(auto&r:x)occurrences+=r.multiplicity;records+=x.size();}
    a.check_cow_tree();b.check_cow_tree();require(occurrences==a.header().occurrences&&occurrences==b.header().occurrences&&
        records==a.header().unique_records&&records==b.header().unique_records,"verify header totals");
    std::cout<<"{\"status\":\"PASS\",\"exact_page_counter\":\"PASS\",\"index\":\"PASS\",\"pages\":"<<a.header().page_count
        <<",\"occurrences\":"<<occurrences<<",\"records\":"<<records<<"}\n";return 0;
}
