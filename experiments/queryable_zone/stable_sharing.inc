// Immutable rule handles plus bounded owner-local exceptions. A journal stores
// the actual canonical input operations; no source image or other owner moves.
using StableCounter=std::map<std::string,uint64_t>;
#ifndef ZIMDB_STABLE_BUDGETED
#define ZIMDB_STABLE_BUDGETED 0
#endif
#ifndef ZIMDB_STABLE_SET_NORMAL_FORM
#define ZIMDB_STABLE_SET_NORMAL_FORM 0
#endif
struct StableReadSource {
    std::function<std::vector<Record>(const std::string&)> lookup;
    std::function<std::string()> summary;
};
#if ZIMDB_STABLE_BUDGETED
StableReadSource stable_sparse_source(const fs::path&);
#endif

struct StableMetrics {uint64_t updates=0,base_owners_read=0,rebases=0,rebase_members=0,layout_switches=0,descriptor_bytes=0,consumer_rewrites=0,base_members=0,journal_bytes=0,commits=0,mutation_charge_bytes=0,rebase_charge_bytes=0,rebase_work_bytes=0,reference_changes=0,layout_credit_deposited=0,layout_work_bytes=0,rules_retired=0,known_owners=0,assignments=0,assignment_charge_bytes=0,materializations=0,materialization_first_base_bytes=0,materialization_charge_bytes=0,materialization_work_bytes=0,query_owners_read=0,query_base_members=0;};
struct StableNode {uint64_t id=0,refs=0,epoch=0,bytes=0,recode_credit=0;bool hot=false,packed_zstd=false,cache_valid=true;StableCounter values;std::string identity;Bytes packed;std::vector<uint64_t*>users;};
struct StableOwner {bool materialized=false;std::map<std::string,bool>overwrite;uint64_t overwrite_bytes=0,cold_charge=0;std::shared_ptr<StableNode>base;StableCounter literal_base;std::map<std::string,int64_t>delta;uint64_t base_bytes=0,delta_bytes=0,physical_epoch=0,epoch_charge=0;};
struct StableRuleStore {
    Image&image;std::string policy;double ratio;bool budgeted=false,forced_rebase=false,unfunded_layout=false,assign_mode=false,no_deferral=false;uint64_t cold_limit=2048;StableReadSource source;uint64_t next_id=0;uint64_t high=64,low=32;StableMetrics metrics;
    std::map<std::string,std::shared_ptr<StableNode>>rules;
    std::map<std::string,StableOwner>owners;
    std::array<std::map<std::string,StableOwner>,64>shards;
    std::vector<std::string>owner_keys()const{std::vector<std::string>keys;if(budgeted){for(const auto&shard:shards)for(const auto&entry:shard)keys.push_back(entry.first);}else for(const auto&entry:owners)keys.push_back(entry.first);return keys;}
    std::string shard_summary()const{std::string out="[";for(size_t i=0;i<64;++i){if(i)out+=",";out+=std::to_string(shards[i].size());}return out+"]";}
    explicit StableRuleStore(Image&i,std::string p="stable",double beta=1,uint64_t cold=2048):image(i),policy(std::move(p)),ratio(beta),cold_limit(cold){require(ratio>0&&ratio<=16,"stable ratio bound");assign_mode=policy=="set_budgeted"||policy=="set_no_deferral"||policy=="set_eager"||policy=="set_no_hysteresis";
        if(assign_mode){require(ZIMDB_STABLE_SET_NORMAL_FORM,"set normal form disabled");require(cold_limit>=128&&cold_limit<=1048576,"cold override byte bound");}
        no_deferral=policy=="set_no_deferral";
        budgeted=policy=="budgeted"||policy=="budgeted_eager"||policy=="budgeted_no_hysteresis"||assign_mode;
        require(policy=="stable"||policy=="eager"||policy=="no_hysteresis"||policy=="no_indirection"||(ZIMDB_STABLE_BUDGETED&&budgeted),"stable policy");
        if(policy=="no_hysteresis"||budgeted)low=high;
        forced_rebase=policy=="eager"||policy=="budgeted_eager"||policy=="set_eager";
        unfunded_layout=policy=="budgeted_no_hysteresis"||policy=="set_no_hysteresis";
        if(budgeted){require(ratio==1,"budgeted proof and interface require alpha=1");
#if ZIMDB_STABLE_BUDGETED
            source=stable_sparse_source(image.data_path());
#endif
        }}
    std::string abstract_body(const Record&r)const{Record t=r;t.load_ns_id=UINT32_MAX;t.load_ns_template=false;if(t.type==2){auto rel=owner_from_key(t.key,std::string(1,'\0'),image.header().flags);rel.pop_back();t.rdata=ns_target_template_relative(rel,t.rdata);}auto b=rr_body(t);return std::string(reinterpret_cast<const char*>(b.data()),b.size());}
    std::shared_ptr<StableNode> intern(StableCounter v){Bytes b;put_varint(b,v.size());for(auto&[k,n]:v){put_varint(b,k.size());b.insert(b.end(),k.begin(),k.end());put_varint(b,n);}std::string identity(reinterpret_cast<const char*>(b.data()),b.size());auto it=rules.find(identity);if(it!=rules.end())return it->second;auto p=std::make_shared<StableNode>();p->id=++next_id;p->identity=identity;p->bytes=b.size();p->values=std::move(v);p->packed=std::move(b);rules.emplace(std::move(identity),p);return p;}
    const StableCounter&values(StableNode&n){if(!n.cache_valid){Bytes raw(n.identity.size());if(n.packed_zstd){auto z=ZSTD_decompress(raw.data(),raw.size(),n.packed.data(),n.packed.size());require(!ZSTD_isError(z)&&z==raw.size(),"stable packed rule decoding");}else raw=n.packed;require(raw.size()==n.identity.size()&&!std::memcmp(raw.data(),n.identity.data(),raw.size()),"stable packed rule identity");size_t p=0;auto count=get_varint(raw.data(),raw.size(),p);require(count<=raw.size(),"stable packed rule count");n.values.clear();for(uint64_t i=0;i<count;++i){auto len=get_varint(raw.data(),raw.size(),p);require(len<=raw.size()-p,"stable packed body length");std::string k(reinterpret_cast<const char*>(raw.data()+p),len);p+=len;auto c=get_varint(raw.data(),raw.size(),p);require(c&&n.values.emplace(std::move(k),c).second,"stable packed member");}require(p==raw.size(),"stable packed trailing bytes");n.cache_valid=true;}return n.values;}
    void layout(StableNode&n){bool want=n.hot;if(!n.hot&&n.refs>=high)want=true;else if(n.hot&&n.refs<=low)want=false;if(want==n.hot)return;
        // A migration is allowed only after enough reference changes have paid
        // its full input/output byte cost. Removing this gate is ONE ablation.
        if(budgeted){uint64_t cost=2*n.identity.size();
            if(!unfunded_layout&&n.recode_credit<cost)return;
            if(!unfunded_layout)n.recode_credit-=cost;
            metrics.layout_work_bytes+=cost;
        }
        Bytes out;bool compressed=false;if(want){out.resize(ZSTD_compressBound(n.identity.size()));auto z=ZSTD_compress(out.data(),out.size(),n.identity.data(),n.identity.size(),1);require(!ZSTD_isError(z),"stable rule packing");out.resize(z);compressed=out.size()<n.identity.size();}if(!compressed)out.assign(n.identity.begin(),n.identity.end());n.hot=want;if(out==n.packed&&compressed==n.packed_zstd)return;n.packed=std::move(out);n.packed_zstd=compressed;n.values.clear();n.cache_valid=false;++n.epoch;++metrics.layout_switches;metrics.descriptor_bytes+=n.identity.size();
        if(policy=="no_indirection")for(auto*p:n.users){*p=n.epoch;++metrics.consumer_rewrites;}
    }
    void fund(StableNode&n){if(budgeted){n.recode_credit+=64;metrics.layout_credit_deposited+=64;++metrics.reference_changes;}}
    void attach(StableOwner&o,const std::shared_ptr<StableNode>&n){o.base=n;fund(*n);++n->refs;if(policy=="no_indirection")n->users.push_back(&o.physical_epoch);layout(*n);o.physical_epoch=n->epoch;}
    void detach(StableOwner&o){auto&n=*o.base;require(n.refs,"stable reference underflow");if(policy=="no_indirection"){auto it=std::find(n.users.begin(),n.users.end(),&o.physical_epoch);require(it!=n.users.end(),"stable consumer link");n.users.erase(it);}--n.refs;fund(n);layout(n);
        if(budgeted&&!n.refs){auto key=n.identity;require(rules.erase(key)==1,"retire unreachable rule");++metrics.rules_retired;}
    }
    static uint64_t weight(const StableCounter&v){uint64_t n=0;for(const auto&[k,c]:v){(void)c;n+=k.size()+32;}return n;}
    uint64_t owner_bytes(StableOwner&o){if(budgeted)return weight(values(*o.base))+weight(o.literal_base);uint64_t n=o.base->bytes;for(auto&[k,c]:o.literal_base)n+=k.size()+16;return n;}
    StableOwner&owner(const std::string&key){auto&table=budgeted?shards[checksum(reinterpret_cast<const uint8_t*>(key.data()),key.size())%64]:owners;auto[it,fresh]=table.try_emplace(key);if(fresh){++metrics.known_owners;if(assign_mode)return it->second;it->second.materialized=true;StableCounter c;auto rs=source.lookup?source.lookup(key):image.get_rrset(key,0);++metrics.base_owners_read;metrics.base_members+=rs.size();for(auto&r:rs)(r.type==2?c:it->second.literal_base)[abstract_body(r)]+=r.multiplicity;attach(it->second,intern(std::move(c)));it->second.base_bytes=owner_bytes(it->second);}return it->second;}
    int64_t count(StableOwner&o,const std::string&body){if(policy=="no_indirection")require(o.physical_epoch==o.base->epoch,"stale physical rule reference");bool ns=body.size()>=2&&!body[0]&&body[1]==2;const auto&v=ns?values(*o.base):o.literal_base;auto it=v.find(body);uint64_t n=it==v.end()?0:it->second;require(n<=uint64_t(INT64_MAX),"stable base count bound");auto d=o.delta.find(body);return int64_t(n)+(d==o.delta.end()?0:d->second);}
    void apply_delta(const Record&r,bool add){auto&o=owner(r.key);std::string body=abstract_body(r);require(r.multiplicity&&r.multiplicity<=uint64_t(INT64_MAX),"stable operation count bound");int64_t before=count(o,body),amount=r.multiplicity;require(before>=0&&(add?before<=INT64_MAX-amount:before>=amount),"stable invalid mutation");
        auto it=o.delta.find(body);if(it!=o.delta.end())o.delta_bytes-=(body.size()+(budgeted?32:sizeof(int64_t)));int64_t d=(it==o.delta.end()?0:it->second)+(add?amount:-amount);if(d){o.delta[body]=d;o.delta_bytes+=(body.size()+(budgeted?32:sizeof(int64_t)));}else if(it!=o.delta.end())o.delta.erase(it);++metrics.updates;
        if(budgeted){uint64_t charge=body.size()+32;o.epoch_charge+=charge;metrics.mutation_charge_bytes+=charge;}
        uint64_t limit=std::max<uint64_t>(128,uint64_t(ratio*o.base_bytes));if(forced_rebase)limit=0;
        if(o.delta_bytes>limit){uint64_t old_weight=o.base_bytes,delta_weight=o.delta_bytes;StableCounter next=values(*o.base);next.insert(o.literal_base.begin(),o.literal_base.end());metrics.rebase_members+=next.size()+o.delta.size();for(auto&[k,x]:o.delta){auto v=next.find(k);int64_t n=(v==next.end()?0:int64_t(v->second))+x;require(n>=0,"stable rebase negative");if(n)next[k]=n;else if(v!=next.end())next.erase(v);}StableCounter ns;o.literal_base.clear();for(auto&[k,n]:next)(k.size()>=2&&!k[0]&&k[1]==2?ns:o.literal_base).emplace(k,n);auto next_rule=intern(std::move(ns));if(next_rule!=o.base){detach(o);attach(o,next_rule);}o.base_bytes=owner_bytes(o);
            if(budgeted){uint64_t work=old_weight+delta_weight+o.base_bytes;
                require(o.base_bytes<=old_weight+delta_weight,"rebase union-support certificate");
                require(delta_weight<=o.epoch_charge,"delta charged by current epoch");
                if(!forced_rebase)require(work<=4*o.epoch_charge,"rebase amortized byte certificate");
                metrics.rebase_work_bytes+=work;metrics.rebase_charge_bytes+=o.epoch_charge;o.epoch_charge=0;
            }
            o.delta.clear();o.delta_bytes=0;++metrics.rebases;}
    }
    StableCounter source_counter(const std::string&key,bool query){
        auto rows=source.lookup?source.lookup(key):image.get_rrset(key,0);
        if(query){++metrics.query_owners_read;metrics.query_base_members+=rows.size();}
        else{++metrics.base_owners_read;metrics.base_members+=rows.size();}
        StableCounter c;for(const auto&r:rows)c[abstract_body(r)]+=r.multiplicity;return c;
    }
    static void apply_overwrite(StableCounter&c,const StableOwner&o){for(const auto&[body,present]:o.overwrite){if(present)c[body]=1;else c.erase(body);}}
    void materialize(const std::string&key,StableOwner&o){
        require(!o.materialized,"owner materialized twice");
        StableCounter c=source_counter(key,false);uint64_t old=weight(c),pending=o.overwrite_bytes;
        apply_overwrite(c,o);uint64_t now=weight(c);
        require(now<=old+pending&&pending<=o.cold_charge,"cold support/charge certificate");
        uint64_t work=old+pending+now;
        require(work<=2*old+2*o.cold_charge,"one-time materialization certificate");
        metrics.materialization_first_base_bytes+=old;metrics.materialization_charge_bytes+=o.cold_charge;metrics.materialization_work_bytes+=work;++metrics.materializations;
        StableCounter ns;for(auto&[body,n]:c)(body.size()>=2&&!body[0]&&body[1]==2?ns:o.literal_base).emplace(body,n);
        attach(o,intern(std::move(ns)));o.base_bytes=owner_bytes(o);o.materialized=true;o.overwrite.clear();o.overwrite_bytes=0;o.cold_charge=0;
    }
    void apply(const Record&r,bool present){
        if(!assign_mode){apply_delta(r,present);return;}
        require(r.multiplicity==1,"set assignment requires one RR");
        ++metrics.assignments;std::string body=abstract_body(r);uint64_t charge=body.size()+32;metrics.assignment_charge_bytes+=charge;
        auto&o=owner(r.key);
        if(!o.materialized){auto[it,fresh]=o.overwrite.emplace(body,present);if(fresh)o.overwrite_bytes+=charge;else it->second=present;o.cold_charge+=charge;
            if(no_deferral||o.overwrite_bytes>cold_limit)materialize(r.key,o);
            return;
        }
        int64_t before=count(o,body),after=present?1:0;
        if(before==after)return;
        Record changed=r;changed.multiplicity=before>after?before-after:after-before;apply_delta(changed,after>before);
    }
    std::vector<Record>read(const std::string&key){auto&o=owner(key);StableCounter c;if(assign_mode&&!o.materialized){c=source_counter(key,true);apply_overwrite(c,o);}else{c=values(*o.base);c.insert(o.literal_base.begin(),o.literal_base.end());}for(auto&[k,d]:o.delta){int64_t n=int64_t(c[k])+d;require(n>=0,"stable query negative");if(n)c[k]=n;else c.erase(k);}std::vector<Record>v;for(auto&[body,n]:c){Record r=known_body_record(key,body);r.multiplicity=n;if(r.type==2)r.rdata=ns_target_expand(key,r.rdata,image.header().flags);v.push_back(std::move(r));}return v;}
    std::string summary()const{const auto&m=metrics;return "{\"assignment_mode\":"+std::string(assign_mode?"true":"false")+",\"cold_limit\":"+std::to_string(cold_limit)+",\"assignments\":"+std::to_string(m.assignments)+",\"assignment_charge_bytes\":"+std::to_string(m.assignment_charge_bytes)+",\"materializations\":"+std::to_string(m.materializations)+",\"materialization_first_base_bytes\":"+std::to_string(m.materialization_first_base_bytes)+",\"materialization_charge_bytes\":"+std::to_string(m.materialization_charge_bytes)+",\"materialization_work_bytes\":"+std::to_string(m.materialization_work_bytes)+",\"query_owners_read\":"+std::to_string(m.query_owners_read)+",\"query_base_members\":"+std::to_string(m.query_base_members)+",\"delta_updates\":"+std::to_string(m.updates)+",\"owner_shard_counts\":"+shard_summary()+",\"mutation_charge_bytes\":"+std::to_string(m.mutation_charge_bytes)+",\"rebase_charge_bytes\":"+std::to_string(m.rebase_charge_bytes)+",\"rebase_work_bytes\":"+std::to_string(m.rebase_work_bytes)+",\"reference_changes\":"+std::to_string(m.reference_changes)+",\"layout_credit_deposited\":"+std::to_string(m.layout_credit_deposited)+",\"layout_work_bytes\":"+std::to_string(m.layout_work_bytes)+",\"rules_retired\":"+std::to_string(m.rules_retired)+",\"read_source\":"+(source.summary?source.summary():"null")+",\"updates\":"+std::to_string(assign_mode?m.assignments:m.updates)+",\"base_owners_read\":"+std::to_string(m.base_owners_read)+",\"base_members_read\":"+std::to_string(m.base_members)+",\"local_rebases\":"+std::to_string(m.rebases)+",\"rebased_rule_members\":"+std::to_string(m.rebase_members)+",\"layout_switches\":"+std::to_string(m.layout_switches)+",\"descriptor_recode_bytes\":"+std::to_string(m.descriptor_bytes)+",\"consumer_reference_rewrites\":"+std::to_string(m.consumer_rewrites)+",\"rule_nodes\":"+std::to_string(rules.size())+",\"loaded_owners\":"+std::to_string(m.known_owners)+",\"journal_bytes\":"+std::to_string(m.journal_bytes)+",\"durable_commits\":"+std::to_string(m.commits)+"}";}
};

void stable_write_batch(FILE*f,const std::vector<std::pair<bool,std::string>>&ops,uint64_t seq,StableMetrics&m){
    Bytes raw;for(auto&[add,w]:ops){raw.push_back(add?'+':'-');put32(raw,w.size());raw.insert(raw.end(),w.begin(),w.end());}require(raw.size()<=64*1024*1024,"stable batch byte bound");Bytes stored(ZSTD_compressBound(raw.size()));auto z=ZSTD_compress(stored.data(),stored.size(),raw.data(),raw.size(),1);require(!ZSTD_isError(z),"stable journal compression");stored.resize(z);uint32_t codec=2;if(stored.size()>=raw.size()){stored=raw;codec=0;}Bytes h;put32(h,raw.size());put32(h,stored.size());put32(h,ops.size());put32(h,codec);put64(h,checksum(raw.data(),raw.size()));put64(h,seq);write_all(f,h.data(),h.size());write_all(f,stored.data(),stored.size());write_all(f,"COMMIT01",8);syscheck(std::fflush(f)==0&&::fsync(::fileno(f))==0,"stable durable commit");m.journal_bytes+=h.size()+stored.size()+8;++m.commits;
}
void stable_replay(const fs::path&path,StableRuleStore&s){
    auto f=open_file(path,"rb");char magic[8];require(std::fread(magic,1,8,f.get())==8&&!std::memcmp(magic,s.assign_mode?"ZSET0001":"ZDLTA001",8),"stable journal magic");uint64_t seq=0;s.metrics.journal_bytes=8;
    for(;;){uint8_t h[32];size_t n=std::fread(h,1,32,f.get());if(!n)break;if(n<32)break;size_t p=0;uint32_t raw=get32(h,32,p),stored=get32(h,32,p),count=get32(h,32,p),codec=get32(h,32,p);auto sum=get64(h,32,p),id=get64(h,32,p);require(raw<=64*1024*1024&&stored<=64*1024*1024&&(codec==0||codec==2)&&id==seq+1,"stable journal frame");Bytes bytes(stored);if(std::fread(bytes.data(),1,stored,f.get())!=stored)break;char end[8];if(std::fread(end,1,8,f.get())!=8)break;require(!std::memcmp(end,"COMMIT01",8),"stable commit marker");Bytes decoded(raw);if(codec==0){require(raw==stored,"stable raw frame");decoded=std::move(bytes);}else{auto z=ZSTD_decompress(decoded.data(),decoded.size(),bytes.data(),bytes.size());require(!ZSTD_isError(z)&&z==raw,"stable replay decompression");}require(checksum(decoded.data(),decoded.size())==sum,"stable replay checksum");p=0;for(uint32_t i=0;i<count;++i){require(p<decoded.size(),"stable operation truncated");char op=decoded[p++];require(op=='+'||op=='-',"stable operation kind");uint32_t len=get32(decoded.data(),decoded.size(),p);require(len<=decoded.size()-p,"stable operation length");std::string w(reinterpret_cast<const char*>(decoded.data()+p),len);p+=len;auto r=record_from_wire(w,s.image.origin(),s.image.header().flags);s.apply(r,op=='+');}require(p==decoded.size(),"stable replay trailing bytes");++seq;++s.metrics.commits;s.metrics.journal_bytes+=32+stored+8;}
    require(!std::ferror(f.get()),"stable replay I/O error");
}
int stable_crud_command(const Options&o){
    auto began=Clock::now();Image im(o.need("image"));std::string policy=o.get("policy","stable");StableRuleStore store(im,policy,std::stod(o.get("exception-ratio","1")),std::stoull(o.get("cold-limit","2048")));fs::path out=o.need("out");require(!fs::exists(out),"stable output must be fresh");fs::create_directories(out);{auto f=open_file(out/"BASE.path","wb");auto path=fs::absolute(o.need("image")).string()+"\n";write_all(f.get(),path.data(),path.size());syscheck(std::fflush(f.get())==0&&::fsync(::fileno(f.get()))==0,"stable base pointer fsync");}auto journal=open_file(out/"operations.zlog","wb");write_all(journal.get(),store.assign_mode?"ZSET0001":"ZDLTA001",8);syscheck(std::fflush(journal.get())==0&&::fsync(::fileno(journal.get()))==0,"stable journal header fsync");store.metrics.journal_bytes=8;sync_directory(out);sync_directory(out.parent_path());
    std::ifstream input(o.need("trace"));require(input.good(),"stable trace input");std::string line;std::vector<std::pair<bool,std::string>>pending;uint64_t seq=0,logical=0;bool explicit_boundaries=o.get("explicit-boundaries","0")=="1";size_t batch=std::stoul(o.get("batch-size","100"));require(batch&&batch<=100000,"stable batch bound");
    auto commit=[&]{if(pending.empty())return;stable_write_batch(journal.get(),pending,++seq,store.metrics);pending.clear();};
    while(std::getline(input,line)){if(!line.empty()&&line.back()=='\r')line.pop_back();if(line.empty()||line[0]=='#')continue;if(line[0]=='C'){commit();++logical;continue;}require(line.size()>2&&(line[0]=='+'||line[0]=='-')&&line[1]=='\t',"stable trace line");std::string wire=recanonicalize_wire(unhex(line.data()+2,line.size()-2));auto r=record_from_wire(wire,im.origin(),im.header().flags);store.apply(r,line[0]=='+');pending.emplace_back(line[0]=='+',std::move(wire));if(!explicit_boundaries&&pending.size()>=batch)commit();}require(!input.bad(),"stable trace read error");commit();journal.reset();sync_directory(out);double seconds=seconds_since(began);
    std::cout<<"{\"status\":\"DURABLE_PENDING_EXTERNAL_VALIDATION\",\"format\":"<<json_string(store.assign_mode?"ZIMSET1":"ZIMDELTA1")<<",\"policy\":"<<json_string(policy)<<",\"seconds\":"<<seconds<<",\"logical_markers\":"<<logical<<",\"metrics\":"<<store.summary()<<",\"base_image_unchanged\":true,\"scope\":\"single-writer rule-store prototype; full base-read and journal-sync costs included; no concurrent-reader/crash-certification claim\"}\n";
    if(!o.get("state-out").empty()){auto f=open_file(o.get("state-out"),"wb");for(const auto&key:store.owner_keys()){std::string marker="OWNER\t"+hex(key)+"\n";write_all(f.get(),marker.data(),marker.size());for(auto&r:store.read(key)){std::string s="RR\t"+std::to_string(r.multiplicity)+"\t"+hex(record_wire(r,im.origin(),nullptr,im.header().flags))+"\n";write_all(f.get(),s.data(),s.size());}}}
    return 0;
}
int stable_recover_command(const Options&o){std::ifstream ref(fs::path(o.need("overlay"))/"BASE.path");std::string base;require(bool(std::getline(ref,base))&&fs::equivalent(base,o.need("image")),"stable overlay base mismatch");Image im(o.need("image"));StableRuleStore s(im,o.get("policy","stable"),1,std::stoull(o.get("cold-limit","2048")));stable_replay(fs::path(o.need("overlay"))/"operations.zlog",s);if(!o.get("state-out").empty()){auto f=open_file(o.get("state-out"),"wb");for(const auto&key:s.owner_keys()){std::string marker="OWNER\t"+hex(key)+"\n";write_all(f.get(),marker.data(),marker.size());for(auto&r:s.read(key)){std::string t="RR\t"+std::to_string(r.multiplicity)+"\t"+hex(record_wire(r,im.origin(),nullptr,im.header().flags))+"\n";write_all(f.get(),t.data(),t.size());}}}std::cout<<"{\"status\":\"REPLAYED_PENDING_EXTERNAL_VALIDATION\",\"metrics\":"<<s.summary()<<"}\n";return 0;}
