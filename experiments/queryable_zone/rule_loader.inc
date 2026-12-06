namespace {
bool rule_label_segment(const std::string&s,size_t p,size_t n,bool terminal){
    size_t end=p+n;if(end>s.size())return false;while(p<end){auto k=static_cast<uint8_t>(s[p++]);if(!k)return terminal&&p==end;if(k>63||k>end-p)return false;p+=k;}return !terminal;
}
void rule_validate_template(const RuleBody&b,const std::string&relative){
    const auto&s=b.encoded;require(!s.empty(),"empty raw rule template");if(s[0]=='L'){require(s.size()<=256&&rule_label_segment(s,1,s.size()-1,true),"invalid raw literal template");return;}
    require(s[0]=='R'&&!relative.empty()&&rule_label_segment(relative,0,relative.size(),false),"invalid raw relative template");size_t p=1;auto n=get_varint(reinterpret_cast<const uint8_t*>(s.data()),s.size(),p);Bytes canonical;put_varint(canonical,n);
    require(p==canonical.size()+1&&std::memcmp(s.data()+1,canonical.data(),canonical.size())==0&&n<=s.size()-p,"noncanonical or short raw relative prefix");
    require(rule_label_segment(s,p,n,false)&&rule_label_segment(s,p+n,s.size()-p-n,true)&&s.size()-p+relative.size()<=255,"invalid relative template segments");
}
struct RuleOrigin {RuleSource source;uint32_t member=0,target_pool=UINT32_MAX;uint64_t count=0;};
struct EffectiveRule {std::map<RuleBody,uint64_t>counts;std::map<RuleBody,std::vector<RuleOrigin>>origins;uint64_t physical_members=0,template_bytes=0,overlay_members=0;};
EffectiveRule coalesce_rule_view(const RuleView&view){
    require(view.supported,"rule view requires full interpreter");EffectiveRule out;
    for(const auto&ref:view.sources)for(uint32_t i=0;i<ref.fragment->members.size();++i){const auto&r=ref.fragment->members[i];rule_validate_template(r.body,view.relative);auto&count=out.counts[r.body];require(r.count<=UINT64_MAX-count,"coalesced NS count overflow");count+=r.count;
        out.origins[r.body].push_back({ref.source,i,r.target_pool,r.count});++out.physical_members;out.template_bytes+=r.body.encoded.size();}
    for(const auto&kv:view.overlay){rule_validate_template(kv.first,view.relative);out.counts[kv.first]=kv.second;out.origins[kv.first].push_back({{3,0,0},0,UINT32_MAX,kv.second});++out.overlay_members;}
    for(auto it=out.counts.begin();it!=out.counts.end();)if(!it->second)it=out.counts.erase(it);else ++it;
    return out;
}
std::string rule_read_json(const ServingReader&r){
    const auto&s=r.rule_stats();auto pool=r.rule_pool_stats();auto retention=r.rule_pool_retention_stats();std::string out="{\"sparse_directory\":"+std::string(r.sparse_directory()?"true":"false")+",\"index_nodes_decoded\":"+std::to_string(r.index_nodes_decoded())+",\"index_node_cache_hits\":"+std::to_string(r.index_node_cache_hits())+",\"directory_entries_loaded\":"+std::to_string(r.directory_entries_loaded())+",\"requested_reader_bytes\":"+std::to_string(s.requested_bytes)+",\"page_stored_bytes\":"+std::to_string(s.page_stored_bytes)+",\"page_misses\":"+std::to_string(s.page_misses)+",\"page_hits\":"+std::to_string(s.page_hits)+",\"stream_raw_bytes\":[";
    for(unsigned i=0;i<5;++i){if(i)out+=',';out+=std::to_string(s.stream_raw[i]);}
    return out+"],\"pool_lookups\":"+std::to_string(pool[0])+",\"pool_block_misses\":"+std::to_string(pool[1])+",\"pool_encoded_access_bytes\":"+std::to_string(pool[2])+",\"pool_raw_decoded_bytes\":"+std::to_string(pool[3])+",\"pool_snapshot_memo_enabled\":"+std::string(retention[0]?"true":"false")+",\"pool_unique_blocks\":"+std::to_string(retention[1])+",\"pool_cache_hits\":"+std::to_string(retention[2])+",\"pool_resident_decoded_bytes\":"+std::to_string(retention[3])+",\"pool_cache_payload_capacity_bytes\":"+std::to_string(retention[4])+",\"metadata_members_scanned\":"+std::to_string(s.metadata_members)+",\"fragment_members_parsed\":"+std::to_string(s.fragment_members)+",\"old_NS_names_instantiated\":"+std::to_string(s.old_target_names)+",\"old_NS_name_bytes\":"+std::to_string(s.old_target_bytes)+",\"local_fragment_cache_clears\":"+std::to_string(s.local_cache_clears)+",\"scope\":\"code-requested or decompressed bytes, not OS physical I/O; directory startup wall time included\"}";
}
std::string rule_view_json(const RuleView&v,const EffectiveRule&e){
    std::string out="{\"key\":"+json_string(hex(v.key))+",\"relative\":"+json_string(hex(v.relative))+",\"state\":"+json_string(v.state)+",\"physical_source_members\":"+std::to_string(e.physical_members)+",\"physical_template_bytes\":"+std::to_string(e.template_bytes)+",\"overlay_members\":"+std::to_string(e.overlay_members)+",\"members\":[";bool first=true;
    for(const auto&entry:e.counts){if(!first)out+=',';first=false;const auto&b=entry.first;out+="{\"class\":"+std::to_string(b.klass)+",\"ttl\":"+std::to_string(b.ttl)+",\"template\":"+json_string(hex(b.encoded))+",\"count\":"+std::to_string(entry.second)+",\"sources\":[";bool fs=true;
        for(const auto&origin:e.origins.at(b)){if(!fs)out+=',';fs=false;out+="{\"kind\":"+std::to_string(origin.source.kind)+",\"page\":"+std::to_string(origin.source.page)+",\"definition\":"+std::to_string(origin.source.definition)+",\"member\":"+std::to_string(origin.member)+",\"target_pool\":"+std::to_string(origin.target_pool)+",\"source_count\":"+std::to_string(origin.count)+"}";}
        out+="]}";}
    return out+"]}";
}
std::vector<std::string>rule_tab_fields(const std::string&line){std::vector<std::string>out;size_t p=0;for(;;){auto at=line.find('\t',p);out.push_back(line.substr(p,at==std::string::npos?at:at-p));if(at==std::string::npos)return out;p=at+1;}}
std::string rule_unhex(const std::string&s){return unhex(s.data(),s.size());}
uint64_t rule_number(const std::string&s){uint64_t n=0;auto p=std::from_chars(s.data(),s.data()+s.size(),n);require(!s.empty()&&p.ec==std::errc{}&&p.ptr==s.data()+s.size(),"invalid unsigned rule field");return n;}
using RuleOverlays=std::map<std::string,std::map<RuleBody,uint64_t>>;
RuleOverlays read_rule_overlays(const std::string&path){
    RuleOverlays out;if(path.empty())return out;std::ifstream f(path);require(f.good(),"open rule overlay");std::string line;
    while(std::getline(f,line)){if(line.empty()||line[0]=='#')continue;auto a=rule_tab_fields(line);require(a.size()==5,"overlay TSV needs5fields");auto klass=rule_number(a[1]),ttl=rule_number(a[2]),count=rule_number(a[4]);require(klass<=65535&&ttl<=UINT32_MAX,"overlay attributes");RuleBody b{static_cast<uint16_t>(klass),static_cast<uint32_t>(ttl),rule_unhex(a[3])};out[rule_unhex(a[0])][std::move(b)]=count;}
    require(f.eof(),"read rule overlay");return out;
}
int rule_view_command(const Options&o){
    auto begin=Clock::now();ServingReader reader(o.need("image").c_str());std::vector<std::string>keys;
    if(!o.get("keys-file").empty()){std::ifstream f(o.need("keys-file"));require(f.good(),"open rule keys");std::string line;while(std::getline(f,line))if(!line.empty())keys.push_back(line=="@"?std::string{}:rule_unhex(line));require(f.eof(),"read rule keys");}
    else keys.push_back(o.get("key").empty()?make_key(name_wire(o.need("name")),reader.origin(),reader.header().flags):rule_unhex(o.need("key")));
    auto overlays=read_rule_overlays(o.get("overlay"));std::cout<<"{\"status\":\"RAW_RULE_VIEWS_NO_TARGET_EXPANSION\",\"views\":[";bool first=true;
    for(const auto&key:keys){auto it=overlays.find(key);auto v=reader.acquire_rule_view(key,it==overlays.end()?nullptr:&it->second);auto e=coalesce_rule_view(v);if(!first)std::cout<<',';first=false;std::cout<<rule_view_json(v,e);}
    std::cout<<"],\"read_stats\":"<<rule_read_json(reader)<<",\"seconds\":"<<seconds_since(begin)<<"}\n";require(std::cout.good(),"rule view output");return 0;
}

// Exact NS counter algebra. The compressed L/R grammar is not assumed injective.
using RuleCounts=std::map<RuleBody,uint64_t>;
struct RuleWork {
    uint64_t names=0,name_bytes=0,rebound_names=0,rebound_bytes=0,scan_members=0,probes=0,
        predicate_calls=0,guard_groups=0,compiled_classes=0,reused_classes=0,owners=0,
        physical_members=0,logical_members=0,interpretations=0,
        context_families=0,context_family_lookups=0,context_exception_owners=0,context_family_reuse=0;
};
std::string rule_expand_raw(const std::string&relative,const std::string&encoded){
    require(!encoded.empty(),"empty rule target");if(encoded[0]=='L')return encoded.substr(1);
    require(encoded[0]=='R'&&!relative.empty(),"bad rule R context");size_t p=1;auto n=get_varint(reinterpret_cast<const uint8_t*>(encoded.data()),encoded.size(),p);
    require(n<=encoded.size()-p,"short rule R prefix");return encoded.substr(p,n)+relative+encoded.substr(p+n);
}
std::string rule_materialize(const std::string&relative,const RuleBody&b,RuleWork&w,bool rebound=false){
    auto t=rule_expand_raw(relative,b.encoded);require(!t.empty()&&t.size()<=255&&wire_name_length(reinterpret_cast<const uint8_t*>(t.data()),t.size())==t.size(),"invalid rule target");
    ++w.names;w.name_bytes+=t.size();if(rebound){++w.rebound_names;w.rebound_bytes+=t.size();}return t;
}
bool rule_matches(const RuleBody&b,uint16_t klass,uint32_t ttl,const std::string&relative,const std::string&target){
    if(b.klass!=klass||b.ttl!=ttl)return false;const auto&s=b.encoded;require(!s.empty(),"empty predicate template");
    if(s[0]=='L')return s.size()==target.size()+1&&s.compare(1,target.size(),target)==0;
    require(s[0]=='R'&&!relative.empty(),"bad predicate R context");size_t p=1;auto n=get_varint(reinterpret_cast<const uint8_t*>(s.data()),s.size(),p);require(n<=s.size()-p,"short predicate R prefix");
    size_t tail=s.size()-p-n;return n+relative.size()+tail==target.size()&&target.compare(0,n,s,p,n)==0&&target.compare(n,relative.size(),relative)==0&&target.compare(n+relative.size(),tail,s,p+n,tail)==0;
}
std::vector<RuleBody>rule_preimages(const RuleCounts&base,uint16_t klass,uint32_t ttl,const std::string&relative,const std::string&target,RuleWork&w,bool interpret){
    ++w.predicate_calls;std::vector<RuleBody>out;
    if(interpret||base.size()<=target.size()+2){for(const auto&kv:base){++w.scan_members;
        bool equal=interpret?(kv.first.klass==klass&&kv.first.ttl==ttl&&(kv.second?rule_materialize(relative,kv.first,w):rule_expand_raw(relative,kv.first.encoded))==target):rule_matches(kv.first,klass,ttl,relative,target);
        if(equal)out.push_back(kv.first);}return out;}
    auto probe=[&](std::string s){++w.probes;RuleBody b{klass,ttl,std::move(s)};auto it=base.find(b);if(it!=base.end())out.push_back(it->first);};
    probe(std::string("L")+target);
    if(!relative.empty())for(size_t p=0;p<target.size()&&static_cast<uint8_t>(target[p]);){
        size_t n=static_cast<uint8_t>(target[p]);require(n<=63&&n+1<=target.size()-p,"invalid query label");
        if(relative.size()<=target.size()-p&&target.compare(p,relative.size(),relative)==0){Bytes v;v.push_back('R');put_varint(v,p);v.insert(v.end(),target.begin(),target.begin()+p);v.insert(v.end(),target.begin()+p+relative.size(),target.end());probe(std::string(reinterpret_cast<const char*>(v.data()),v.size()));}
        p+=n+1;
    }
    std::sort(out.begin(),out.end());out.erase(std::unique(out.begin(),out.end(),[](const auto&a,const auto&b){return !(a<b)&&!(b<a);}),out.end());return out;
}
void rule_blob(Bytes&out,const std::string&s){put_varint(out,s.size());out.insert(out.end(),s.begin(),s.end());}
void rule_body(Bytes&out,const RuleBody&b){put_varint(out,b.klass);put_varint(out,b.ttl);rule_blob(out,b.encoded);}
Bytes rule_counts_bytes(const RuleCounts&v){Bytes out;put_varint(out,v.size());for(const auto&kv:v){rule_body(out,kv.first);put_varint(out,kv.second);}return out;}
std::string rule_bytes_key(const Bytes&v){return std::string(reinterpret_cast<const char*>(v.data()),v.size());}
using RuleSigned=__int128_t;
void rule_signed(Bytes&out,RuleSigned n){unsigned __int128 v=static_cast<unsigned __int128>(n);for(unsigned i=0;i<16;++i){out.push_back(static_cast<uint8_t>(v));v>>=8;}}
struct RuleSummary {RuleSigned delta=0,low=0,high=0;void append(RuleSigned d){delta+=d;low=std::min(low,delta);high=std::max(high,delta);}};
struct RuleInput {char kind=0;std::string key,source,target;uint16_t klass=1;uint32_t ttl=0;uint64_t count=0;};
using RuleTrace=std::map<std::string,std::vector<RuleInput>>;
std::string rule_key_field(const std::string&s){return s=="@"?std::string{}:rule_unhex(s);}
RuleTrace rule_read_trace(const std::string&path){
    std::ifstream f(path);require(f.good(),"open rule trace");RuleTrace out;std::string line;uint64_t rows=0;
    while(std::getline(f,line)){if(line.empty()||line[0]=='#')continue;auto a=rule_tab_fields(line);require(a.size()>=3&&a[0].size()==1,"rule trace arity");RuleInput e;e.kind=a[0][0];e.key=rule_key_field(a[1]);
        if(e.kind=='M'){require(a.size()==3,"merge trace arity");e.source=rule_key_field(a[2]);}
        else{require((e.kind=='I'||e.kind=='D')&&a.size()==6,"update trace arity");auto c=rule_number(a[2]),t=rule_number(a[3]);e.count=rule_number(a[5]);require(c<=65535&&t<=UINT32_MAX&&e.count,"invalid update attributes");e.klass=c;e.ttl=t;e.target=rule_unhex(a[4]);require(!e.target.empty()&&e.target.size()<=255&&wire_name_length(reinterpret_cast<const uint8_t*>(e.target.data()),e.target.size())==e.target.size(),"invalid update target");}
        out[e.key].push_back(std::move(e));++rows;
    }require(f.eof()&&rows,"empty or unreadable trace");return out;
}
struct RuleGroup {RuleBody canonical;std::vector<RuleBody>aliases;RuleSummary summary;};
struct RuleStep {bool merge=false;std::vector<RuleGroup>groups;RuleCounts incoming;};
struct RulePlan {std::vector<RuleStep>steps;std::string signature;};
RuleCounts rule_patch(const RuleCounts&base,const RuleCounts&next);
struct RuleBaseData {RuleCounts pristine,initial,initial_patch;uint64_t id=0;unsigned __int128 total=0;size_t relative_skeleton=0;bool has_relative=false;};
std::shared_ptr<RuleBaseData>rule_base_data(RuleCounts pristine,RuleCounts initial){
    auto d=std::make_shared<RuleBaseData>();d->pristine=std::move(pristine);d->initial=std::move(initial);d->initial_patch=rule_patch(d->pristine,d->initial);for(const auto&kv:d->initial)d->total+=kv.second;
    for(const auto*counts:{&d->pristine,&d->initial})for(const auto&kv:*counts)if(kv.first.encoded[0]=='R'){const auto&s=kv.first.encoded;size_t p=1;(void)get_varint(reinterpret_cast<const uint8_t*>(s.data()),s.size(),p);d->relative_skeleton=std::max(d->relative_skeleton,s.size()-p);d->has_relative=true;}return d;
}
struct RuleBase {
    std::shared_ptr<const RuleBaseData>data;const RuleCounts&pristine;const RuleCounts&initial;std::string relative;
    RuleBase(std::shared_ptr<const RuleBaseData>d,std::string r):data(std::move(d)),pristine(data->pristine),initial(data->initial),relative(std::move(r)){}
    RuleBase(const RuleCounts&p,const RuleCounts&i,std::string r):RuleBase(rule_base_data(p,i),std::move(r)){}
};
class RuleBaseReader {
    ServingReader&reader_;const RuleOverlays&overlays_;std::unordered_map<std::string,std::shared_ptr<const RuleBase>>owners_;
    std::unordered_map<std::string,std::shared_ptr<const RuleBaseData>>recipes_,states_;uint64_t next_state_=1;
public:
    RuleBaseReader(ServingReader&r,const RuleOverlays&o):reader_(r),overlays_(o){}
    std::shared_ptr<const RuleBase>get(const std::string&key,RuleWork&w){auto it=owners_.find(key);if(it!=owners_.end())return it->second;
        auto v=reader_.acquire_rule_view(key);require(v.supported,"rule base requires full interpreter");Bytes recipe;put_varint(recipe,v.sources.size());for(const auto&ref:v.sources){put_varint(recipe,ref.source.kind);put_varint(recipe,ref.source.kind==1?0:ref.source.page);put_varint(recipe,ref.source.definition);w.physical_members+=ref.fragment->members.size();}
        auto overlay=overlays_.find(key);if(overlay!=overlays_.end()){for(const auto&kv:overlay->second)rule_validate_template(kv.first,v.relative);auto bytes=rule_counts_bytes(overlay->second);recipe.insert(recipe.end(),bytes.begin(),bytes.end());}else put_varint(recipe,0);
        auto recipe_key=rule_bytes_key(recipe);auto found=recipes_.find(recipe_key);std::shared_ptr<const RuleBaseData>data;
        if(found!=recipes_.end())data=found->second;else{auto plain=coalesce_rule_view(v);auto initial=plain.counts;if(overlay!=overlays_.end())for(const auto&kv:overlay->second){if(kv.second)initial[kv.first]=kv.second;else initial.erase(kv.first);}
            auto signature=rule_counts_bytes(plain.counts),tail=rule_counts_bytes(initial);signature.insert(signature.end(),tail.begin(),tail.end());auto state_key=rule_bytes_key(signature);auto state=states_.find(state_key);
            if(state!=states_.end())data=state->second;else{auto d=rule_base_data(std::move(plain.counts),std::move(initial));d->id=next_state_++;data=d;states_.emplace(std::move(state_key),data);}recipes_.emplace(std::move(recipe_key),data);}
        require(!data->has_relative||(!v.relative.empty()&&data->relative_skeleton+v.relative.size()<=255),"rule state invalid in owner context");w.logical_members+=data->pristine.size();auto b=std::make_shared<RuleBase>(data,std::move(v.relative));owners_[key]=b;return b;}
};
RulePlan rule_describe(const RuleBase&base,const std::vector<RuleInput>&events,RuleBaseReader&sources,RuleWork&w,bool interpret,bool make_signature=true){
    RulePlan plan;std::unique_ptr<RuleCounts>changed_universe;const RuleCounts*universe=&base.initial;size_t at=0;
    auto writable_universe=[&]()->RuleCounts&{if(!changed_universe){changed_universe=std::make_unique<RuleCounts>(*universe);universe=changed_universe.get();}return *changed_universe;};
    while(at<events.size()){
        if(events[at].kind=='M'){auto src=sources.get(events[at].source,w);RuleStep step;step.merge=true;
            for(const auto&kv:src->initial){auto b=kv.first;if(!b.encoded.empty()&&b.encoded[0]=='R'&&src->relative!=base.relative)b.encoded=std::string("L")+rule_materialize(src->relative,b,w,true);
                auto&n=step.incoming[b];require(kv.second<=UINT64_MAX-n,"incoming rule count overflow");n+=kv.second;writable_universe().emplace(b,kv.second);}
            plan.steps.push_back(std::move(step));++at;continue;
        }
        std::map<RuleBody,RuleSummary>summaries;
        for(;at<events.size()&&events[at].kind!='M';++at){const auto&e=events[at];RuleBody b{e.klass,e.ttl,ns_target_template_relative(base.relative,e.target)};summaries[b].append(e.kind=='I'?static_cast<RuleSigned>(e.count):-static_cast<RuleSigned>(e.count));}
        RuleStep step;
        for(const auto&kv:summaries){auto t=rule_expand_raw(base.relative,kv.first.encoded); // NEW input's target, not an old-rule expansion.
            RuleGroup group{kv.first,rule_preimages(*universe,kv.first.klass,kv.first.ttl,base.relative,t,w,interpret),kv.second};
            // An earlier exact merge fallback may have created this canonical
            // Body even though it was absent from the original source universe.
            group.aliases.push_back(group.canonical);std::sort(group.aliases.begin(),group.aliases.end());group.aliases.erase(std::unique(group.aliases.begin(),group.aliases.end(),[](const auto&a,const auto&b){return !(a<b)&&!(b<a);}),group.aliases.end());step.groups.push_back(std::move(group));}
        if(at<events.size())for(const auto&g:step.groups)writable_universe().emplace(g.canonical,0);
        plan.steps.push_back(std::move(step));
    }
    if(!make_signature)return plan;
    Bytes signature={'G'};put_varint(signature,base.data->id);if(!base.data->id){auto a=rule_counts_bytes(base.pristine),b=rule_counts_bytes(base.initial);signature.insert(signature.end(),a.begin(),a.end());signature.insert(signature.end(),b.begin(),b.end());}put_varint(signature,plan.steps.size());
    for(const auto&step:plan.steps){signature.push_back(step.merge?'M':'U');if(step.merge){auto q=rule_counts_bytes(step.incoming);signature.insert(signature.end(),q.begin(),q.end());}
        else{put_varint(signature,step.groups.size());for(const auto&g:step.groups){rule_body(signature,g.canonical);put_varint(signature,g.aliases.size());for(const auto&b:g.aliases)rule_body(signature,b);rule_signed(signature,g.summary.delta);rule_signed(signature,g.summary.low);rule_signed(signature,g.summary.high);}}}
    unsigned __int128 upper=base.data->total;for(const auto&e:events)if(e.kind=='I')upper+=e.count;for(const auto&s:plan.steps)if(s.merge)for(const auto&kv:s.incoming)upper+=kv.second;
    signature.push_back(upper>UINT64_MAX?'C':'S');if(upper>UINT64_MAX)rule_blob(signature,base.relative); // A fallback may canonicalize context-dependent aliases.
    plan.signature=rule_bytes_key(signature);return plan;
}
struct RuleConcreteBody {uint16_t klass=1;uint32_t ttl=0;std::string target;bool operator<(const RuleConcreteBody&o)const{if(klass!=o.klass)return klass<o.klass;if(ttl!=o.ttl)return ttl<o.ttl;return byte_less(target,o.target);}};
using RuleConcrete=std::map<RuleConcreteBody,uint64_t>;
RuleConcrete rule_concrete(const RuleCounts&counts,const std::string&relative,RuleWork&w){RuleConcrete out;for(const auto&kv:counts){RuleConcreteBody b{kv.first.klass,kv.first.ttl,rule_materialize(relative,kv.first,w)};auto&n=out[b];require(kv.second<=UINT64_MAX-n,"concrete NS count overflow");n+=kv.second;}return out;}
RuleCounts rule_encode_concrete(const RuleConcrete&counts,const std::string&relative){RuleCounts out;for(const auto&kv:counts)if(kv.second)out[{kv.first.klass,kv.first.ttl,ns_target_template_relative(relative,kv.first.target)}]=kv.second;return out;}
void rule_merge_counts(RuleCounts&counts,const RuleCounts&incoming,const std::string&relative,RuleWork&w){
    unsigned __int128 total=0;for(const auto&kv:counts)total+=kv.second;for(const auto&kv:incoming)total+=kv.second;
    if(total<=UINT64_MAX){for(const auto&kv:incoming)counts[kv.first]+=kv.second;return;}
    ++w.interpretations;auto concrete=rule_concrete(counts,relative,w),add=rule_concrete(incoming,relative,w);
    for(const auto&kv:add){auto&n=concrete[kv.first];require(kv.second<=UINT64_MAX-n,"merged concrete NS overflow");n+=kv.second;}counts=rule_encode_concrete(concrete,relative);
}
RuleCounts rule_compile(const RuleBase&base,const RulePlan&plan,RuleWork&w){
    RuleCounts counts=base.initial;
    for(const auto&step:plan.steps){if(step.merge){rule_merge_counts(counts,step.incoming,base.relative,w);continue;}
        for(const auto&g:step.groups){++w.guard_groups;RuleSigned n=0;for(const auto&b:g.aliases){auto it=counts.find(b);if(it!=counts.end())n+=it->second;}
            require(n+g.summary.low>=0&&n+g.summary.high<=static_cast<RuleSigned>(UINT64_MAX),"rule counter prefix guard rejected");auto next=static_cast<uint64_t>(n+g.summary.delta);
            for(const auto&b:g.aliases)counts.erase(b);if(next)counts[g.canonical]=next;
        }
    }return counts;
}
RuleCounts rule_compile_patch(const RuleBase&base,const RulePlan&plan,RuleWork&w){
    RuleCounts patch=base.data->initial_patch;unsigned __int128 total=base.data->total;
    auto get=[&](const RuleBody&b){auto it=patch.find(b);if(it!=patch.end())return it->second;auto original=base.pristine.find(b);return original==base.pristine.end()?uint64_t(0):original->second;};
    for(const auto&step:plan.steps){if(step.merge){unsigned __int128 extra=0;for(const auto&kv:step.incoming)extra+=kv.second;
            if(total+extra<=UINT64_MAX){for(const auto&kv:step.incoming)patch[kv.first]=get(kv.first)+kv.second;total+=extra;}
            else{RuleCounts current=base.pristine;for(const auto&kv:patch){if(kv.second)current[kv.first]=kv.second;else current.erase(kv.first);}rule_merge_counts(current,step.incoming,base.relative,w);patch=rule_patch(base.pristine,current);total=0;for(const auto&kv:current)total+=kv.second;}continue;}
        for(const auto&g:step.groups){++w.guard_groups;RuleSigned n=0;for(const auto&b:g.aliases)n+=get(b);require(n+g.summary.low>=0&&n+g.summary.high<=static_cast<RuleSigned>(UINT64_MAX),"rule counter prefix guard rejected");auto next=static_cast<uint64_t>(n+g.summary.delta);for(const auto&b:g.aliases)patch[b]=0;patch[g.canonical]=next;total=total-static_cast<unsigned __int128>(n)+next;}
    }
    for(auto it=patch.begin();it!=patch.end();){auto old=base.pristine.find(it->first);if(it->second==(old==base.pristine.end()?0:old->second))it=patch.erase(it);else ++it;}return patch;
}
void rule_prune_patch(RuleCounts&patch,const RuleBase&base){for(auto it=patch.begin();it!=patch.end();){auto old=base.pristine.find(it->first);if(it->second==(old==base.pristine.end()?0:old->second))it=patch.erase(it);else ++it;}}
void rule_state_key(Bytes&out,const RuleBase&base){put_varint(out,base.data->id);if(!base.data->id){auto a=rule_counts_bytes(base.pristine),b=rule_counts_bytes(base.initial);out.insert(out.end(),a.begin(),a.end());out.insert(out.end(),b.begin(),b.end());}}
RuleGroup rule_single_group(const RuleBase&base,const RuleInput&e,RuleWork&w,bool interpret){
    RuleGroup g;g.canonical={e.klass,e.ttl,ns_target_template_relative(base.relative,e.target)};g.aliases=rule_preimages(base.initial,e.klass,e.ttl,base.relative,e.target,w,interpret);g.aliases.push_back(g.canonical);std::sort(g.aliases.begin(),g.aliases.end());g.aliases.erase(std::unique(g.aliases.begin(),g.aliases.end(),[](const auto&a,const auto&b){return !(a<b)&&!(b<a);}),g.aliases.end());g.summary.append(e.kind=='I'?static_cast<RuleSigned>(e.count):-static_cast<RuleSigned>(e.count));return g;
}
std::string rule_single_key(const RuleBase&base,const RuleInput&e,const RuleGroup&g){
    Bytes out={static_cast<uint8_t>(e.kind)};rule_state_key(out,base);rule_body(out,g.canonical);put_varint(out,g.aliases.size());for(const auto&b:g.aliases)rule_body(out,b);put_varint(out,e.count);return rule_bytes_key(out);
}
RuleCounts rule_single_update_patch(const RuleBase&base,const RuleGroup&g,RuleWork&w){
    ++w.guard_groups;RuleSigned n=0;for(const auto&b:g.aliases){auto it=base.initial.find(b);if(it!=base.initial.end())n+=it->second;}require(n+g.summary.low>=0&&n+g.summary.high<=static_cast<RuleSigned>(UINT64_MAX),"rule counter prefix guard rejected");RuleCounts patch=base.data->initial_patch;for(const auto&b:g.aliases)patch[b]=0;patch[g.canonical]=static_cast<uint64_t>(n+g.summary.delta);rule_prune_patch(patch,base);return patch;
}
// Solve equalities of two single-slot templates BEFORE querying every owner.
// Nonidentical R(p,c,q)=R(a,c,b) reduces (after cancellations) to d*c=c*e.
// Its solutions are periodic prefixes with the required rotation residue.
struct RuleSegments{bool relative=false;std::string left,right;};
RuleSegments rule_segments(const RuleBody&b){
    const auto&s=b.encoded;require(!s.empty(),"empty context-family body");
    if(s[0]=='L')return{false,s.substr(1),{}};
    require(s[0]=='R',"unknown context-family body");size_t at=1;auto n=get_varint(reinterpret_cast<const uint8_t*>(s.data()),s.size(),at);require(n<=s.size()-at,"short context-family prefix");
    return{true,s.substr(at,n),s.substr(at+n)};
}
struct RuleContextFamily{std::vector<RuleBody>universal;std::unordered_set<std::string>exceptions;bool ready=false;uint64_t patch_id=0;};
void rule_context_exception(std::unordered_set<std::string>&out,const std::string&literal,const RuleSegments&pattern){
    if(literal.size()<pattern.left.size()+pattern.right.size()||literal.compare(0,pattern.left.size(),pattern.left)||literal.compare(literal.size()-pattern.right.size(),pattern.right.size(),pattern.right))return;
    auto context=literal.substr(pattern.left.size(),literal.size()-pattern.left.size()-pattern.right.size());
    if(!context.empty()&&rule_label_segment(context,0,context.size(),false))out.insert(std::move(context));
}
void rule_periodic_exceptions(std::unordered_set<std::string>&out,RuleSegments x,RuleSegments y){
    if(x.left.size()+x.right.size()!=y.left.size()+y.right.size())return;
    if(x.left.size()<y.left.size())std::swap(x,y);
    if(x.left.size()==y.left.size())return; // Identical bodies handled as universal.
    if(x.left.compare(0,y.left.size(),y.left)||y.right.size()<x.right.size()||y.right.compare(y.right.size()-x.right.size(),x.right.size(),x.right))return;
    auto d=x.left.substr(y.left.size()),e=y.right.substr(0,y.right.size()-x.right.size());
    if(d.size()!=e.size()||d.empty())return;
    auto rotation=(d+d).find(e);if(rotation>=d.size())return;
    std::vector<size_t>pi(d.size());for(size_t i=1;i<d.size();++i){size_t j=pi[i-1];while(j&&d[i]!=d[j])j=pi[j-1];if(d[i]==d[j])++j;pi[i]=j;}
    size_t period=d.size()-pi.back();if(d.size()%period)period=d.size();
    size_t skeleton=x.left.size()+x.right.size();if(skeleton>=255)return;
    std::string context;context.reserve(255-skeleton);
    for(size_t length=1;length<=255-skeleton;++length){context.push_back(d[(length-1)%d.size()]);
        if(length%period==rotation%period&&rule_label_segment(context,0,context.size(),false))out.insert(context);}
}
RuleContextFamily rule_build_context_family(const RuleBase&base,const RuleBody&canonical,RuleWork&w){
    ++w.context_families;RuleContextFamily out;auto target=rule_segments(canonical);
    for(const auto&kv:base.initial){const auto&b=kv.first;if(b.klass!=canonical.klass||b.ttl!=canonical.ttl)continue;
        if(!(b<canonical)&&!(canonical<b)){out.universal.push_back(b);continue;}
        auto old=rule_segments(b);
        if(!old.relative&&!target.relative)continue;
        if(!old.relative)rule_context_exception(out.exceptions,old.left,target);
        else if(!target.relative)rule_context_exception(out.exceptions,target.left,old);
        else rule_periodic_exceptions(out.exceptions,old,target);
    }
    // Canonical-support closure is retained even when absent from the base.
    out.universal.push_back(canonical);std::sort(out.universal.begin(),out.universal.end());out.universal.erase(std::unique(out.universal.begin(),out.universal.end(),[](const auto&a,const auto&b){return !(a<b)&&!(b<a);}),out.universal.end());
    return out;
}
std::string rule_context_family_key(const RuleBase&base,const RuleInput&e,const RuleBody&canonical){Bytes key={'F',static_cast<uint8_t>(e.kind)};rule_state_key(key,base);rule_body(key,canonical);put_varint(key,e.count);return rule_bytes_key(key);}
std::string rule_single_merge_key(const RuleBase&base,const RuleBase&src){
    Bytes out={'M'};rule_state_key(out,base);rule_state_key(out,src);out.push_back(!src.data->has_relative?'L':base.relative==src.relative?'S':'D');if(src.data->has_relative&&base.relative!=src.relative)rule_blob(out,src.relative);return rule_bytes_key(out);
}
RuleCounts rule_single_merge_patch(const RuleBase&base,const RuleBase&src,RuleWork&w){
    require(base.data->total+src.data->total<=UINT64_MAX,"fast merge requires sufficient total guard");RuleCounts patch=base.data->initial_patch;
    for(const auto&kv:src.initial){auto b=kv.first;if(b.encoded[0]=='R'&&src.relative!=base.relative)b.encoded=std::string("L")+rule_materialize(src.relative,b,w,true);auto at=patch.find(b);uint64_t old=0;if(at!=patch.end())old=at->second;else{auto original=base.pristine.find(b);if(original!=base.pristine.end())old=original->second;}patch[b]=old+kv.second;}
    rule_prune_patch(patch,base);return patch;
}
RuleCounts rule_interpret_all(const RuleBase&base,const std::vector<RuleInput>&events,RuleBaseReader&sources,RuleWork&w){
    ++w.interpretations;auto counts=rule_concrete(base.initial,base.relative,w);
    for(const auto&e:events){if(e.kind=='M'){auto src=sources.get(e.source,w);auto incoming=rule_concrete(src->initial,src->relative,w);for(const auto&kv:incoming){auto&n=counts[kv.first];require(kv.second<=UINT64_MAX-n,"interpreted merge overflow");n+=kv.second;}continue;}
        RuleConcreteBody b{e.klass,e.ttl,e.target};auto&n=counts[b];if(e.kind=='I'){require(e.count<=UINT64_MAX-n,"interpreted insert overflow");n+=e.count;}else{require(e.count<=n,"interpreted deletion underflow");n-=e.count;}if(!n)counts.erase(b);
    }return rule_encode_concrete(counts,base.relative);
}
RuleCounts rule_patch(const RuleCounts&base,const RuleCounts&next){RuleCounts patch;for(const auto&kv:base)if(!next.count(kv.first))patch[kv.first]=0;for(const auto&kv:next){auto it=base.find(kv.first);if(it==base.end()||it->second!=kv.second)patch[kv.first]=kv.second;}return patch;}
struct RuleProgram {std::string image,origin;uint64_t image_bytes=0,flags=0;std::vector<RuleCounts>classes;std::vector<std::pair<std::string,uint64_t>>owners;};
void rule_write_program(const RuleProgram&p,const std::string&path){
    Bytes out={'Z','R','U','L','E','0','0','6'};rule_blob(out,p.image);rule_blob(out,p.origin);put_varint(out,p.image_bytes);put_varint(out,p.flags);put_varint(out,p.classes.size());
    for(const auto&c:p.classes){auto v=rule_counts_bytes(c);out.insert(out.end(),v.begin(),v.end());}put_varint(out,p.owners.size());for(const auto&kv:p.owners){rule_blob(out,kv.first);put_varint(out,kv.second);}
    int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL,0644);syscheck(fd>=0,"create rule program (must not exist)");size_t at=0;
    while(at<out.size()){auto n=::write(fd,out.data()+at,out.size()-at);if(n<0&&errno==EINTR)continue;syscheck(n>0,"write rule program");at+=n;}syscheck(::fsync(fd)==0,"fsync rule program");syscheck(::close(fd)==0,"close rule program");
    auto slash=path.find_last_of('/');std::string parent=slash==std::string::npos?".":path.substr(0,slash);if(parent.empty())parent="/";fd=::open(parent.c_str(),O_RDONLY|O_DIRECTORY);syscheck(fd>=0,"open rule parent");syscheck(::fsync(fd)==0,"fsync rule parent");::close(fd);
}
RuleProgram rule_read_program(const std::string&path){
    std::ifstream f(path,std::ios::binary);require(f.good(),"open rule program");Bytes bytes((std::istreambuf_iterator<char>(f)),{});require(bytes.size()>=8&&std::memcmp(bytes.data(),"ZRULE006",8)==0,"invalid rule program header");size_t at=8;
    auto number=[&](){return get_varint(bytes.data(),bytes.size(),at);};auto blob=[&](){auto n=number();require(n<=bytes.size()-at,"short rule program blob");std::string s(reinterpret_cast<const char*>(bytes.data()+at),n);at+=n;return s;};
    RuleProgram p;p.image=blob();p.origin=blob();p.image_bytes=number();p.flags=number();auto n=number();require(n<=bytes.size(),"invalid rule program classes");
    for(uint64_t i=0;i<n;++i){RuleCounts c;auto m=number();require(m<=bytes.size(),"invalid rule patch length");for(uint64_t j=0;j<m;++j){auto k=number(),t=number();require(k<=65535&&t<=UINT32_MAX,"invalid rule program attributes");RuleBody b{static_cast<uint16_t>(k),static_cast<uint32_t>(t),blob()};auto count=number();require(c.emplace(std::move(b),count).second,"duplicate rule patch body");}p.classes.push_back(std::move(c));}
    n=number();require(n<=bytes.size(),"invalid owner assignment length");std::string previous;for(uint64_t i=0;i<n;++i){auto key=blob();auto id=number();require(id<p.classes.size()&&(i==0||byte_less(previous,key)),"invalid rule owner assignment");previous=key;p.owners.emplace_back(std::move(key),id);}require(at==bytes.size(),"trailing rule program bytes");return p;
}
std::string rule_work_json(const RuleWork&w){return "{\"old_NS_target_evaluations\":"+std::to_string(w.names)+",\"old_NS_target_evaluation_bytes\":"+std::to_string(w.name_bytes)+",\"metric_scope\":\"semantic template evaluations and returned lengths, not string allocations or copy bytes; legacy instantiated fields alias these events\",\"old_NS_names_instantiated\":"+std::to_string(w.names)+",\"old_NS_name_bytes\":"+std::to_string(w.name_bytes)+",\"context_rebound_names\":"+std::to_string(w.rebound_names)+",\"context_rebound_bytes\":"+std::to_string(w.rebound_bytes)+",\"scan_members\":"+std::to_string(w.scan_members)+",\"inverse_probes\":"+std::to_string(w.probes)+",\"predicate_calls\":"+std::to_string(w.predicate_calls)+",\"guard_groups\":"+std::to_string(w.guard_groups)+",\"compiled_classes\":"+std::to_string(w.compiled_classes)+",\"reused_classes\":"+std::to_string(w.reused_classes)+",\"owners\":"+std::to_string(w.owners)+",\"physical_members\":"+std::to_string(w.physical_members)+",\"logical_members\":"+std::to_string(w.logical_members)+",\"interpretations\":"+std::to_string(w.interpretations)+",\"context_families\":"+std::to_string(w.context_families)+",\"context_family_lookups\":"+std::to_string(w.context_family_lookups)+",\"context_exception_owners\":"+std::to_string(w.context_exception_owners)+",\"context_family_reuse\":"+std::to_string(w.context_family_reuse)+"}";}
int rule_load_command(const Options&o){
    auto begin=Clock::now();bool profile=o.get("profile-rule-stages")=="1";auto variant=o.get("variant","full");require(variant=="full"||variant=="no_direct_predicate"||variant=="no_quotient"||variant=="expand_all"||variant=="no_sparse_directory"||variant=="no_context_family"||variant=="no_dependency_memo","unknown rule-load variant");auto trace=rule_read_trace(o.need("trace"));auto overlays=read_rule_overlays(o.get("overlay"));auto phase_trace=profile?Clock::now():begin;ServingReader reader(o.need("image").c_str(),8*1024*1024,variant!="no_sparse_directory",variant!="no_dependency_memo");auto phase_reader=profile?Clock::now():begin;RuleBaseReader sources(reader,overlays);RuleWork work;RuleProgram program;program.image=o.need("image");program.origin=reader.origin();program.flags=reader.header().flags;struct stat st{};syscheck(::stat(program.image.c_str(),&st)==0,"stat rule base");program.image_bytes=st.st_size;
    std::unordered_map<std::string,uint64_t>compiled,patch_ids;std::unordered_map<std::string,RuleContextFamily>families;uint64_t fused_owners=0;
    for(const auto&kv:trace){++work.owners;auto base=sources.get(kv.first,work);RuleCounts patch;std::string signature;bool quotient=variant!="no_quotient";bool cache_hit=false;uint64_t id=0;RuleContextFamily*save_family=nullptr;
        auto hit=[&](){if(!quotient)return false;auto it=compiled.find(signature);if(it==compiled.end())return false;id=it->second;++work.reused_classes;cache_hit=true;return true;};
        if(variant=="expand_all"){auto result=rule_interpret_all(*base,kv.second,sources,work);patch=rule_patch(base->pristine,result);++work.compiled_classes;}
        else if(kv.second.size()==1&&kv.second[0].kind!='M'){
            ++fused_owners;const auto&e=kv.second[0];bool specialized=false;
            if(variant=="full"||variant=="no_sparse_directory"||variant=="no_dependency_memo"){
                ++work.context_family_lookups;RuleBody canonical{e.klass,e.ttl,ns_target_template_relative(base->relative,e.target)};auto key=rule_context_family_key(*base,e,canonical);auto found=families.find(key);
                if(found==families.end())found=families.emplace(std::move(key),rule_build_context_family(*base,canonical,work)).first;
                auto&family=found->second;
                if(!family.exceptions.count(base->relative)){
                    specialized=true;if(family.ready){id=family.patch_id;cache_hit=true;++work.reused_classes;++work.context_family_reuse;}
                    else{RuleGroup g;g.canonical=std::move(canonical);g.aliases=family.universal;g.summary.append(e.kind=='I'?static_cast<RuleSigned>(e.count):-static_cast<RuleSigned>(e.count));patch=rule_single_update_patch(*base,g,work);++work.compiled_classes;save_family=&family;}
                }else ++work.context_exception_owners;
            }
            if(!specialized){auto g=rule_single_group(*base,e,work,variant=="no_direct_predicate");if(quotient)signature=rule_single_key(*base,e,g);if(!hit()){patch=rule_single_update_patch(*base,g,work);++work.compiled_classes;}}
        }else{
            std::shared_ptr<const RuleBase>src;if(kv.second.size()==1&&kv.second[0].kind=='M')src=sources.get(kv.second[0].source,work);
            if(src&&base->data->total+src->data->total<=UINT64_MAX){++fused_owners;if(quotient)signature=rule_single_merge_key(*base,*src);if(!hit()){patch=rule_single_merge_patch(*base,*src,work);++work.compiled_classes;}}
            else{auto plan=rule_describe(*base,kv.second,sources,work,variant=="no_direct_predicate",quotient);signature=std::move(plan.signature);if(!hit()){patch=rule_compile_patch(*base,plan,work);++work.compiled_classes;}}
        }
        if(!cache_hit){auto key=rule_bytes_key(rule_counts_bytes(patch));auto inserted=patch_ids.emplace(std::move(key),program.classes.size());id=inserted.first->second;if(inserted.second)program.classes.push_back(std::move(patch));if(save_family){save_family->patch_id=id;save_family->ready=true;}if(quotient&&variant!="expand_all"&&!signature.empty())compiled.emplace(std::move(signature),id);}
        program.owners.emplace_back(kv.first,id);
    }
    auto phase_compile=profile?Clock::now():begin;rule_write_program(program,o.need("out"));auto phase_write=profile?Clock::now():begin;
    auto elapsed=[](auto a,auto b){return std::chrono::duration<double>(b-a).count();};std::string phases=profile?"{\"trace_parse_seconds\":"+std::to_string(elapsed(begin,phase_trace))+",\"reader_init_seconds\":"+std::to_string(elapsed(phase_trace,phase_reader))+",\"owner_compile_seconds\":"+std::to_string(elapsed(phase_reader,phase_compile))+",\"write_fsync_seconds\":"+std::to_string(elapsed(phase_compile,phase_write))+"}":"null";std::cout<<"{\"status\":\"COMPILED_RULE_PROGRAM\",\"variant\":"<<json_string(variant)<<",\"program_classes\":"<<program.classes.size()<<",\"fused_single_owners\":"<<fused_owners<<",\"work\":"<<rule_work_json(work)<<",\"read_stats\":"<<rule_read_json(reader)<<",\"seconds_including_fsync\":"<<seconds_since(begin)<<",\"profile_stages\":"<<phases<<",\"materialized_zim\":false}\n";return 0;
}
int rule_read_command(const Options&o){
    auto program=rule_read_program(o.need("program"));auto image=o.get("image",program.image);require(image==program.image,"rule program base path differs");struct stat st{};syscheck(::stat(image.c_str(),&st)==0,"stat rule read base");require(static_cast<uint64_t>(st.st_size)==program.image_bytes,"rule base size changed");ServingReader reader(image.c_str());require(reader.origin()==program.origin&&reader.header().flags==program.flags,"rule base header changed");RuleWork work;
    std::cout<<"{\"status\":\"RULE_PROGRAM_READBACK\",\"views\":[";bool first=true;
    for(const auto&kv:program.owners){auto v=reader.acquire_rule_view(kv.first);auto e=coalesce_rule_view(v);for(const auto&change:program.classes[kv.second]){if(change.second)e.counts[change.first]=change.second;else e.counts.erase(change.first);}auto concrete=rule_concrete(e.counts,v.relative,work);
        if(!first)std::cout<<',';first=false;std::cout<<"{\"key\":"<<json_string(hex(kv.first))<<",\"members\":[";bool member=true;for(const auto&m:concrete){if(!member)std::cout<<',';member=false;std::cout<<"{\"class\":"<<m.first.klass<<",\"ttl\":"<<m.first.ttl<<",\"target\":"<<json_string(hex(m.first.target))<<",\"count\":"<<m.second<<'}';}std::cout<<"]}";
    }std::cout<<"],\"read_stats\":"<<rule_read_json(reader)<<",\"readback_work\":"<<rule_work_json(work)<<"}\n";require(std::cout.good(),"rule readback output");return 0;
}
int rule_fixture_selftest(){
    auto relative=name_wire("foo.");relative.pop_back();auto target=name_wire("foo.foo.example.");
    RuleBody literal{1,300,std::string("L")+target};Bytes x={'R'};put_varint(x,0);auto tail=name_wire("foo.example.");x.insert(x.end(),tail.begin(),tail.end());RuleBody r0{1,300,rule_bytes_key(x)};
    x={'R'};put_varint(x,relative.size());x.insert(x.end(),relative.begin(),relative.end());tail=name_wire("example.");x.insert(x.end(),tail.begin(),tail.end());RuleBody r1{1,300,rule_bytes_key(x)};
    auto a=std::make_shared<RuleFragment>(),b=std::make_shared<RuleFragment>();for(unsigned i=0;i<4096;++i)a->members.push_back({literal,1,17});b->members.push_back({literal,3,19});b->members.push_back({r0,4,23});
    RuleView v;v.relative=relative;v.sources={ {a,{1,0,7}},{b,{2,1,9}} };v.overlay[literal]=7;
    auto effective=coalesce_rule_view(v);require(effective.physical_members==4098&&effective.counts.size()==2&&effective.counts.at(literal)==7&&effective.counts.at(r0)==4&&effective.origins.at(literal).size()==4098,"physical duplicate/latest overlay fixture");
    v.overlay[literal]=0;effective=coalesce_rule_view(v);require(!effective.counts.count(literal)&&effective.counts.at(r0)==4,"overlay tombstone fixture");
    RuleCounts counts={{literal,3},{r0,2},{r1,4}};for(unsigned i=0;i<2000;++i)counts[{1,300,std::string("L")+name_wire("x"+std::to_string(i)+".example.")}]=1;counts[{3,300,literal.encoded}]=11;counts[{1,301,literal.encoded}]=13;
    RuleWork inverse;auto hits=rule_preimages(counts,1,300,relative,target,inverse,false);require(hits.size()==3&&inverse.probes<=target.size()+2&&!inverse.names,"all-preimages bound fixture");
    RuleBase base{counts,counts,relative};RulePlan plan;RuleStep step;RuleGroup g;g.canonical={1,300,ns_target_template_relative(relative,target)};g.aliases=hits;g.summary.append(-4);g.summary.append(2);step.groups.push_back(g);plan.steps.push_back(step);RuleWork direct;auto out=rule_compile(base,plan,direct);
    RuleWork oracle;auto concrete=rule_concrete(out,relative,oracle);require(concrete.at({1,300,target})==7&&concrete.at({3,300,target})==11&&concrete.at({1,301,target})==13&&!direct.names,"alias-safe prefix update fixture");
    plan.steps[0].groups[0].summary={};plan.steps[0].groups[0].summary.append(-10);plan.steps[0].groups[0].summary.append(10);bool rejected=false;try{rule_compile(base,plan,direct);}catch(const std::exception&){rejected=true;}require(rejected,"prefix underflow must reject despite zero net delta");
    RuleCounts huge={{literal,UINT64_MAX}},incoming={{{1,300,std::string("L")+name_wire("other.example.")},1}};RuleWork fallback;rule_merge_counts(huge,incoming,relative,fallback);require(huge.size()==2&&fallback.interpretations==1,"conservative overflow fallback must not reject valid distinct names");
    rejected=false;try{rule_merge_counts(huge,{{literal,1}},relative,fallback);}catch(const std::exception&){rejected=true;}require(rejected,"exact merged overflow must reject");
    auto bad=literal;bad.encoded="R";bad.encoded.push_back(static_cast<char>(0x80));bad.encoded.push_back(0);bad.encoded+=tail;rejected=false;try{rule_validate_template(bad,relative);}catch(const std::exception&){rejected=true;}require(rejected,"noncanonical varint grammar must reject");
    std::cout<<"{\"status\":\"PASS_RULE_FIXTURE_SELFTEST\",\"physical_members\":4098,\"coalesced_after_override\":2,\"semantic_preimages\":3,\"inverse_probes\":"<<inverse.probes<<",\"direct_old_names\":0,\"prefix_underflow_rejected\":true,\"conservative_fallback_valid\":true,\"exact_overflow_rejected\":true,\"noncanonical_template_rejected\":true}\n";return 0;
}
}
