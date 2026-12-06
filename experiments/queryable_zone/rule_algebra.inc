// Exact effect test for owner programs S(NS) + literal RR multiset.
// The shared dictionary is immutable; only NS operations can affect S.
struct RuleDelta { Record record; bool add=true; };
struct RuleDecision { bool keep_shared=false; bool template_algebra=false; uint64_t reference=0,shared_members=0; };
struct RuleApplied { std::vector<Record> rows; uint64_t base_occurrences=0; RuleDecision decision; };
static std::atomic<uint64_t> rule_guard_calls{0},rule_guard_reuse{0},rule_shared_expansions{0},rule_expanded_members{0};
static bool rule_guard_enabled=true;
static std::atomic<uint64_t> rule_symbolic_members_scanned{0},rule_template_operations{0};

RuleDecision rule_decide(const IrFrame&frame,const std::vector<RuleDelta>&ops,const NsPoolBuilder&pool,bool guard){
    size_t p=0;uint64_t ref=get_varint(frame.bytes.data(),frame.bytes.size(),p);
    RuleDecision d;d.reference=ref;
    if(ref){require(ref-1<=UINT32_MAX,"rule reference overflow");d.shared_members=pool.program_statistics(ref-1).members;}
    bool touches_shared=false,templated_operand=false;
    for(const auto&op:ops){require(op.record.key==frame.key&&op.record.load_ns_id==UINT32_MAX,"rule operation context mismatch");require(op.record.multiplicity,"rule operation zero count");touches_shared|=op.record.type==2;templated_operand|=op.record.load_ns_template;require(!op.record.load_ns_template||op.record.type==2,"non-NS template operand");}
    d.keep_shared=ref&&guard&&!touches_shared;d.template_algebra=guard&&touches_shared&&(ref||templated_operand);
    ++rule_guard_calls;if(d.keep_shared)++rule_guard_reuse;
    return d;
}

RuleApplied rule_apply(const IrFrame&frame,const std::vector<RuleDelta>&ops,const NsPoolBuilder&pool,const NsPoolReader&reader,uint32_t flags,bool guard){
    RuleApplied out;out.decision=rule_decide(frame,ops,pool,guard);
    auto rows=interpret_owner_ir(frame,pool,reader,flags,out.decision.keep_shared||out.decision.template_algebra);
    if(out.decision.template_algebra){std::vector<Record>v;for(auto&r:rows){if(r.load_ns_id==UINT32_MAX){v.push_back(std::move(r));continue;}auto ns=reader.definition_v2(r.load_ns_id);rule_symbolic_members_scanned+=ns.size();for(auto&t:ns){t.key=frame.key;t.load_ns_template=true;v.push_back(std::move(t));}}rows=std::move(v);}
    out.base_occurrences=group_occurrences(rows);
    std::string relative=owner_from_key(frame.key,std::string(1,'\0'),flags);relative.pop_back();
    auto body_of=[&](const Record&r,bool operand){Record t=r;if(out.decision.template_algebra&&t.type==2&&!t.load_ns_template){t.rdata=ns_target_template_relative(relative,t.rdata);++rule_template_operations;}t.load_ns_template=false;return rr_body(t);};
    std::map<std::string,uint64_t> counts;
    std::vector<Record> symbols;
    for(auto&r:rows){if(r.load_ns_id!=UINT32_MAX){symbols.push_back(std::move(r));continue;}auto b=body_of(r,false);std::string key(reinterpret_cast<const char*>(b.data()),b.size());auto&n=counts[key];require(r.multiplicity<=UINT64_MAX-n,"rule base count overflow");n+=r.multiplicity;}
    for(const auto&op:ops){auto b=body_of(op.record,true);std::string key(reinterpret_cast<const char*>(b.data()),b.size());auto&n=counts[key];if(op.add){require(op.record.multiplicity<=UINT64_MAX-n,"rule add overflow");n+=op.record.multiplicity;}else{require(n>=op.record.multiplicity,"rule deletion is not present");n-=op.record.multiplicity;}}
    out.rows=std::move(symbols);
    for(auto&[body,n]:counts)if(n){Record r=known_body_record(frame.key,body);r.multiplicity=n;if(out.decision.template_algebra&&r.type==2){r.load_ns_template=true;if(r.rdata[0]=='L')r.load_ns_estimate=r.rdata.size()-1;else{size_t p=1;(void)get_varint(reinterpret_cast<const uint8_t*>(r.rdata.data()),r.rdata.size(),p);r.load_ns_estimate=r.rdata.size()-p+relative.size();}}out.rows.push_back(std::move(r));}
    return out;
}

// Both producers certify the same fixed owner context and native normal form.
RuleApplied rule_merge(const IrFrame&left,const IrFrame&right,const NsPoolBuilder&pool,const NsPoolReader&reader,uint32_t flags){
    require(left.key==right.key,"rule merge context mismatch");
    auto right_rows=interpret_owner_ir(right,pool,reader,flags,true);std::vector<RuleDelta>ops;
    for(auto&r:right_rows){if(r.load_ns_id==UINT32_MAX){ops.push_back({std::move(r),true});continue;}auto ns=reader.definition_v2(r.load_ns_id);rule_symbolic_members_scanned+=ns.size();for(auto&t:ns){t.key=right.key;t.load_ns_template=true;ops.push_back({std::move(t),true});}}
    return rule_apply(left,ops,pool,reader,flags,true);
}

std::vector<Record> rule_materialize(const std::vector<Record>&rows,const NsPoolReader&reader,uint32_t flags){
    std::vector<Record>out;
    for(const auto&r:rows){if(r.load_ns_id==UINT32_MAX){Record t=r;if(t.load_ns_template){t.rdata=ns_target_expand(t.key,t.rdata,flags);t.load_ns_template=false;}out.push_back(std::move(t));continue;}auto v=reader.definition_v2(r.load_ns_id);for(auto&t:v){t.key=r.key;t.rdata=ns_target_expand(t.key,t.rdata,flags);out.push_back(std::move(t));}}
    return out;
}

int rule_selftest_command(const Options&o){
    fs::path work=o.need("work");require(!fs::exists(work),"rule selftest needs fresh work");fs::create_directories(work);
    const uint32_t flags=kFrontFlag|kCowIndexFlag|kCompactKeyFlag|kRrsetPageFlag|kNsPoolFlag|kColumnPageFlag|kNsTemplateFlag|kNsec3PageLinkFlag;
    std::string origin=name_wire("example."),key=make_key(name_wire("owner-with-long-label.example."),origin,flags);
    std::vector<Record>base;
    for(unsigned i=0;i<3;++i){Record r;r.key=key;r.type=2;r.klass=1;r.ttl=3600;r.rdata=name_wire("ns"+std::to_string(i)+(i?".owner-with-long-label.provider.example.":".provider.example."));base.push_back(r);}
    for(unsigned i=0;i<2;++i){Record r;r.key=key;r.type=1;r.klass=1;r.ttl=3600;r.rdata=std::string({char(192),char(0),char(2),char(i+1)});base.push_back(r);}
    NsPoolBuilder pool(128);IrFrame frame=compile_owner_ir(key,base,pool,flags,true);std::vector<Record>base2=base;base2[0].multiplicity=3;base2[3].ttl=17;IrFrame frame2=compile_owner_ir(key,base2,pool,flags,true);pool.freeze();pool.prepare_literal_groups();pool.prepare_program_statistics();
    auto f=open_file(work/"pool.bin","w+b");ImageHeader h{};write_all(f.get(),&h,sizeof(h));auto pm=pool.write(f.get());std::memcpy(h.reserved+sizeof(CowIndexMeta),&pm,sizeof(pm));auto n=::ftello(f.get());syscheck(std::fflush(f.get())==0,"rule test pool flush");Bytes bytes(n);pread_exact(::fileno(f.get()),bytes.data(),bytes.size(),0);NsPoolReader reader(bytes.data(),bytes.size(),h,&pool);
    uint64_t seed=0x12022026,cases=0,zero=0,expanded=0,invalid=0;
    auto next=[&](){seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;return seed;};
    auto counter=[&](const std::vector<Record>&rs){std::map<std::string,uint64_t>m;for(const auto&r:rs)m[record_wire(r,origin,nullptr,flags)]+=r.multiplicity;return m;};
    for(unsigned c=0;c<2000;++c){std::vector<RuleDelta>ops;auto expected=counter(base);unsigned mode=c%8;
        if(mode==4||mode==5){Record r=base[c%3];if(mode==5){ops.push_back({r,false});auto k=record_wire(r,origin,nullptr,flags);if(!--expected[k])expected.erase(k);}r.rdata=name_wire((c%2?"ns-new.owner-with-long-label.":"ns-new.")+std::string("provider.example."));ops.push_back({r,true});expected[record_wire(r,origin,nullptr,flags)]++;}
        else if(mode==0||mode==3||mode==6||mode==7){Record r=base[3];r.type=(c%2)?28:16;r.rdata=r.type==28?std::string(16,char(c%251)):std::string({char(2),char('x'),char('a'+c%26)});ops.push_back({r,true});expected[record_wire(r,origin,nullptr,flags)]++;}
        else{Record r=base[next()%base.size()];ops.push_back({r,false});auto k=record_wire(r,origin,nullptr,flags);require(expected[k],"oracle delete");if(!--expected[k])expected.erase(k);if(mode==2){Record s=r;s.ttl+=17;ops.push_back({s,true});expected[record_wire(s,origin,nullptr,flags)]++;}}
        auto a=rule_apply(frame,ops,pool,reader,flags,true);auto actual=counter(rule_materialize(a.rows,reader,flags));require(actual==expected,"rule independent wire multiset oracle");auto encoded=encode_page(a.rows,false,true,flags,&pool);auto decoded=decode_page(encoded,false,true,flags,&reader);require(counter(decoded)==expected,"rule encoder/reader wire multiset oracle");
        auto b=rule_apply(frame,ops,pool,reader,flags,false);require(counter(rule_materialize(b.rows,reader,flags))==expected,"rule conservative oracle");
        bool touches=false;for(auto&op:ops)touches|=op.record.type==2;
        require(a.decision.keep_shared==!touches,"rule effect decision");if(a.decision.keep_shared||a.decision.template_algebra)++zero;else expanded+=a.decision.shared_members;++cases;
    }
    auto merged=rule_merge(frame,frame2,pool,reader,flags);auto want=counter(base);for(auto&[k,n]:counter(base2))want[k]+=n;require(counter(rule_materialize(merged.rows,reader,flags))==want,"rule merge wire oracle");auto ep=encode_page(merged.rows,false,true,flags,&pool);require(counter(decode_page(ep,false,true,flags,&reader))==want,"rule merge encoded oracle");
    IrFrame bad=frame2;bad.key+="x";try{rule_merge(frame,bad,pool,reader,flags);throw std::logic_error("context-changing merge accepted");}catch(const std::runtime_error&e){require(std::string(e.what())=="rule merge context mismatch","wrong merge rejection");}
    auto op=base[4];op.rdata[3]=99;try{rule_apply(frame,{{op,false}},pool,reader,flags,true);throw std::logic_error("missing delete accepted");}catch(const std::runtime_error&e){require(std::string(e.what())=="rule deletion is not present","wrong invalid delete error");++invalid;}
    std::cout<<"{\"status\":\"PASS\",\"cases\":"<<cases<<",\"merge_cases\":1,\"context_mismatch_rejected\":1,\"invalid_deletes_rejected\":"<<invalid<<",\"zero_expansion_cases\":"<<zero<<",\"expanded_shared_members\":"<<expanded<<",\"shared_members_per_touched_rule\":3,\"oracle\":\"INDEPENDENT_FULL_WIRE_MULTISET\",\"guard\":\"canonical_native_NS_templates_fixed_owner_or_disjoint_literal\"}\n";return 0;
}
