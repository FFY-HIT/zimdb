// Actual complete-page + serialized leaf costs. Fixed q per window keeps all internal-index cost identical.
struct SegmentEdge{bool valid=false;Bytes bytes;PageIndex page{};uint64_t occurrences=0,leaf_bytes=0;uint32_t policy=0,capacity_skips=0;
 uint64_t cost()const{return bytes.size()+leaf_bytes;}};
struct SegmentRow{uint32_t from,to;bool valid;uint64_t page_bytes,leaf_bytes,records,occurrences,checksum;uint32_t policy,capacity_skips;};
struct SegmentResult{uint64_t first=0;uint32_t count=0,q=0;uint64_t records=0,occurrences=0,dp_cost=0,fixed_cost=0;
 std::string first_key,last_key;std::vector<SegmentEdge>dp,fixed;std::vector<uint32_t>dp_cuts,fixed_cuts;std::vector<SegmentRow>rows;uint64_t states=0,transitions=0;};
bool segment_capacity(const std::string&s){return s=="column decoded streams exceed page bound"||s=="column container exceeds page bound"||s=="selection decoded page bound"||s=="selection container bound";}
struct SegmentPlan{uint64_t cost=UINT64_MAX,dev=UINT64_MAX;std::vector<uint32_t>cuts;uint64_t states=0,transitions=0;};
SegmentPlan segment_solve(const std::vector<std::vector<SegmentEdge>>&e,uint32_t n,const std::vector<uint32_t>&fixed){
 const uint64_t INF=UINT64_MAX/4;size_t q=fixed.size()-1;std::vector<std::vector<uint64_t>>d(q+1,std::vector<uint64_t>(n+1,INF)),dev=d;
 std::vector<std::vector<int>>prev(q+1,std::vector<int>(n+1,-1));d[0][0]=dev[0][0]=0;SegmentPlan out;
 for(size_t k=0;k<q;++k)for(uint32_t i=0;i<n;++i)if(d[k][i]!=INF){++out.states;
  for(uint32_t j=i+1;j<=n;++j){const auto&a=e[i][j];if(!a.valid)continue;++out.transitions;uint64_t v=d[k][i]+a.cost(),z=dev[k][i]+uint64_t(std::abs(int(j)-int(fixed[k+1])));
   if(v<d[k+1][j]||(v==d[k+1][j]&&z<dev[k+1][j])){d[k+1][j]=v;dev[k+1][j]=z;prev[k+1][j]=i;}}}
 require(d[q][n]!=INF,"segment no feasible path despite control");out.cost=d[q][n];out.dev=dev[q][n];uint32_t j=n;out.cuts.push_back(n);
 for(size_t k=q;k>0;--k){int i=prev[k][j];require(i>=0,"segment predecessor");j=i;out.cuts.push_back(j);}std::reverse(out.cuts.begin(),out.cuts.end());return out;
}
class SegmentContext{
public:
 SegmentContext(const fs::path&p,const RefineMapping&m,const std::vector<std::string>&entries):im(p),mapping(m),reader(m.data,im.committed_bytes(),im.header()),both(65536,true){for(size_t i=0;i<entries.size();++i)both.remember_existing(i,entries[i]);}
 SegmentEdge encode(const std::vector<Record>&records,const PageIndex&source,const Bytes*original){SegmentEdge best;best.page=source;best.page.record_count=records.size();for(auto&r:records)best.occurrences+=r.multiplicity;
  CowNode leaf;leaf.leaf=true;leaf.page=best.page;best.leaf_bytes=encode_cow_node(leaf).size();
  auto take=[&](const Bytes&c,uint32_t policy,bool original_frame){auto b=refine_container(c,original_frame);if(!best.valid||b.size()<best.bytes.size()){best.valid=true;best.bytes=std::move(b);best.policy=policy;}};
  auto rank=[&](const Bytes&c,uint32_t policy){try{auto b=refine_rank_local(c);if(b!=c)take(b,policy,false);}catch(const std::runtime_error&e){if(segment_capacity(e.what())){++best.capacity_skips;return;}throw;}};
  if(original){take(*original,0,true);rank(*original,1);}
  if(records.size()<=kMaxPage/8){try{auto c=encode_column_page_v3(records,true,im.header().flags,&both);take(c,2,false);rank(c,3);}catch(const std::runtime_error&e){if(segment_capacity(e.what()))++best.capacity_skips;else throw;}}
  else ++best.capacity_skips;
  return best;
 }
 SegmentResult window(uint64_t first,uint32_t n,uint32_t span){SegmentResult out;out.first=first;out.count=n;std::vector<Record>records;std::vector<size_t>off{0};std::vector<PageIndex>ix;std::vector<Bytes>originals;
  for(uint32_t i=0;i<n;++i){auto x=im.index(first+i);require(x.codec==0&&x.encoded_size==x.decoded_size,"segment outer codec0 required");ix.push_back(x);originals.emplace_back(mapping.data+x.offset,mapping.data+x.offset+x.encoded_size);require(checksum(originals.back().data(),originals.back().size())==x.checksum,"segment input checksum");
   auto v=im.page(first+i);require(v.size()==x.record_count&&!v.empty(),"segment source records");std::sort(v.begin(),v.end(),refine_record_less);require(v.front().key==std::string(reinterpret_cast<const char*>(x.first_key),x.first_key_length),"segment source first key");
   if(!records.empty())require(!byte_less(v.front().key,records.back().key),"segment source page key ranges inverted");for(auto&r:v)out.occurrences+=r.multiplicity;records.insert(records.end(),std::make_move_iterator(v.begin()),std::make_move_iterator(v.end()));off.push_back(records.size());}
  out.records=records.size();out.first_key=records.front().key;out.last_key=records.back().key;std::vector<std::vector<SegmentEdge>>edges(n,std::vector<SegmentEdge>(n+1));
  for(uint32_t i=0;i<n;++i)for(uint32_t j=i+1;j<=std::min(n,i+span);++j){std::vector<Record>part(records.begin()+off[i],records.begin()+off[j]);std::sort(part.begin(),part.end(),refine_record_less);edges[i][j]=encode(part,ix[i],j==i+1?&originals[i]:nullptr);auto&e=edges[i][j];
   out.rows.push_back({i,j,e.valid,e.bytes.size(),e.leaf_bytes,uint64_t(part.size()),e.occurrences,e.valid?checksum(e.bytes.data(),e.bytes.size()):0,e.policy,e.capacity_skips});}
  out.fixed_cuts={0};uint32_t p=0;while(p<n){uint32_t j=(p+2<=n&&edges[p][p+2].valid)?p+2:p+1;require(edges[p][j].valid,"segment original single page infeasible");out.fixed_cuts.push_back(j);out.fixed_cost+=edges[p][j].cost();p=j;}
  out.q=out.fixed_cuts.size()-1;auto plan=segment_solve(edges,n,out.fixed_cuts);out.dp_cost=plan.cost;out.states=plan.states;out.transitions=plan.transitions;out.dp_cuts=plan.cuts;require(out.dp_cost<=out.fixed_cost,"segment DP dominance");
  std::vector<std::pair<uint32_t,uint32_t>>checked;
  auto collect=[&](const std::vector<uint32_t>&cuts,std::vector<SegmentEdge>&dest){for(size_t k=1;k<cuts.size();++k){uint32_t i=cuts[k-1],j=cuts[k];auto&e=edges[i][j];
    if(std::find(checked.begin(),checked.end(),std::make_pair(i,j))==checked.end()){checked.push_back({i,j});auto decoded=decode_column_page_v3(e.bytes,true,im.header().flags,&reader);std::vector<Record>expected(records.begin()+off[i],records.begin()+off[j]);refine_equal(expected,decoded);require(decoded.size()==expected.size(),"segment selected record count");}
    dest.push_back(e);}};
  collect(out.fixed_cuts,out.fixed);collect(out.dp_cuts,out.dp);return out;
 }
 Image im;const RefineMapping&mapping;NsPoolReader reader;NsPoolBuilder both;
};
class SegmentWorkers{
public:
 SegmentWorkers(size_t n,const fs::path&p,const RefineMapping&m,const std::vector<std::string>&entries){for(size_t i=0;i<n;++i)contexts.push_back(std::make_unique<SegmentContext>(p,m,entries));
  for(size_t i=0;i<n;++i)threads.emplace_back([this,i]{while(true){std::function<void(SegmentContext&)>job;{std::unique_lock<std::mutex>l(mu);ready.wait(l,[&]{return stop||!jobs.empty();});if(stop&&jobs.empty())return;job=std::move(jobs.front());jobs.pop_front();}job(*contexts[i]);}});}
 ~SegmentWorkers(){{std::lock_guard<std::mutex>l(mu);stop=true;}ready.notify_all();for(auto&t:threads)if(t.joinable())t.join();}
 std::future<SegmentResult>submit(uint64_t first,uint32_t n,uint32_t span){auto task=std::make_shared<std::packaged_task<SegmentResult(SegmentContext&)>>([=](SegmentContext&c){return c.window(first,n,span);});auto f=task->get_future();{std::lock_guard<std::mutex>l(mu);jobs.emplace_back([task](SegmentContext&c){(*task)(c);});}ready.notify_one();return f;}
private:std::vector<std::unique_ptr<SegmentContext>>contexts;std::vector<std::thread>threads;std::mutex mu;std::condition_variable ready;bool stop=false;std::deque<std::function<void(SegmentContext&)>>jobs;
};
std::string segment_cuts(const std::vector<uint32_t>&v){std::string s;for(auto i:v){if(!s.empty())s+=';';s+=std::to_string(i);}return s;}
int segment_dp_command(const Options&o){auto began=Clock::now();Image source(o.need("image"));uint32_t mask=kCowIndexFlag|kNsPoolFlag|kColumnPageFlag|kNsec3PageLinkFlag|kCompactKeyFlag|kFrontFlag;
 require((source.header().flags&mask)==mask,"segment requires front-coded cow v3 NS image");uint64_t first=std::stoull(o.get("page-start","0")),count=std::stoull(o.get("page-count",std::to_string(source.header().page_count)));
 require(first<source.header().page_count&&count&&count<=source.header().page_count-first,"segment page window");auto W=std::stoul(o.get("window-pages","16")),span=std::stoul(o.get("max-span","4")),T=std::stoul(o.get("threads","1"));require(W>=2&&W<=64&&span>=2&&span<=8&&T&&T<=32,"segment parameter bounds");
 RefineMapping mapping(source.data_path());NsPoolReader pool(mapping.data,source.committed_bytes(),source.header());auto oldpool=pool.meta();std::vector<std::string>entries;for(uint32_t id=0;id<oldpool.entries;++id)entries.push_back(pool.lookup(id));
 RefineOutput dp(o.need("out"),source.header()),fixed(o.need("fixed-out"),source.header());std::ofstream maps(o.need("map-out"));auto prefix=o.need("certificate-prefix");std::ofstream edges(prefix+".edges.csv"),windows(prefix+".windows.csv");require(maps.good()&&edges.good()&&windows.good(),"segment certificate open");
 maps<<"source_first,source_count,new_first,new_count,records,occurrences\n";edges<<"window,source_first,source_count,q,from,to,valid,page_bytes,leaf_bytes,records,occurrences,checksum,policy,capacity_skips\n";
 windows<<"window,source_first,source_count,q,dp_cost,fixed_cost,dp_cuts,fixed_cuts,states,transitions\n";
 uint64_t window_count=(count+W-1)/W,done=0,submitted=0,changed=0,strict=0,dp_cost=0,fixed_cost=0,dp_leaf=0,fixed_leaf=0,states=0,transitions=0,edge_count=0,invalid=0;
 std::string previous_last;bool have_previous=false;
 auto write=[&](RefineOutput&writer,const std::vector<SegmentEdge>&v,uint64_t&leaf){for(auto&e:v){RefinePage p;p.source=e.page;p.occurrences=e.occurrences;writer.page(p,e.bytes);leaf+=e.leaf_bytes;}};
 {SegmentWorkers workers(T,source.data_path(),mapping,entries);std::deque<std::future<SegmentResult>>pending;while(done<window_count){while(submitted<window_count&&pending.size()<2*T){uint64_t start=first+submitted*W;pending.push_back(workers.submit(start,std::min<uint64_t>(W,first+count-start),span));++submitted;}
  auto r=pending.front().get();pending.pop_front();if(have_previous)require(!byte_less(r.first_key,previous_last),"segment source window key ranges inverted");previous_last=r.last_key;have_previous=true;maps<<r.first<<','<<r.count<<','<<dp.h.page_count<<','<<r.q<<','<<r.records<<','<<r.occurrences<<'\n';
  for(auto&e:r.rows){edges<<done<<','<<r.first<<','<<r.count<<','<<r.q<<','<<e.from<<','<<e.to<<','<<e.valid<<','<<e.page_bytes<<','<<e.leaf_bytes<<','<<e.records<<','<<e.occurrences<<','<<e.checksum<<','<<e.policy<<','<<e.capacity_skips<<'\n';++edge_count;invalid+=!e.valid;}
  windows<<done<<','<<r.first<<','<<r.count<<','<<r.q<<','<<r.dp_cost<<','<<r.fixed_cost<<','<<segment_cuts(r.dp_cuts)<<','<<segment_cuts(r.fixed_cuts)<<','<<r.states<<','<<r.transitions<<'\n';
  write(dp,r.dp,dp_leaf);write(fixed,r.fixed,fixed_leaf);dp_cost+=r.dp_cost;fixed_cost+=r.fixed_cost;changed+=r.dp_cuts!=r.fixed_cuts;strict+=r.dp_cost<r.fixed_cost;states+=r.states;transitions+=r.transitions;++done;
  if(done%256==0)std::cerr<<"SEGMENT "<<done<<'/'<<window_count<<" windows "<<seconds_since(began)<<" seconds\n";
 }}
 dp.pool(mapping,oldpool,false);fixed.pool(mapping,oldpool,false);dp.finish();fixed.finish();maps.flush();edges.flush();windows.flush();require(maps.good()&&edges.good()&&windows.good(),"segment certificate write");
 require(dp.h.page_count==fixed.h.page_count&&dp.h.unique_records==fixed.h.unique_records&&dp.h.occurrences==fixed.h.occurrences,"segment global totals");
 auto internal_dp=dp.store.created_bytes-dp_leaf,internal_fixed=fixed.store.created_bytes-fixed_leaf;require(internal_dp==internal_fixed,"segment internal index invariance");
 require(dp.page_bytes+dp_leaf==dp_cost&&fixed.page_bytes+fixed_leaf==fixed_cost,"segment objective accounting");require(fixed.bytes-dp.bytes==fixed_cost-dp_cost&&dp.bytes<=fixed.bytes,"segment whole physical dominance");
 bool whole=first==0&&count==source.header().page_count;std::cout<<"{\"status\":\"PACKED_PENDING_EXTERNAL_VALIDATION\",\"scope\":"<<json_string(whole?"WHOLE_IMAGE":"PAGE_WINDOW")<<",\"source_bytes\":"<<fs::file_size(source.data_path())<<",\"image_bytes\":"<<dp.bytes<<",\"fixed_bytes\":"<<fixed.bytes<<",\"source_pages\":"<<count<<",\"new_pages\":"<<dp.h.page_count<<",\"records\":"<<dp.h.unique_records<<",\"occurrences\":"<<dp.h.occurrences<<",\"windows\":"<<done<<",\"changed_windows\":"<<changed<<",\"strict_improvement_windows\":"<<strict<<",\"dp_objective\":"<<dp_cost<<",\"fixed_objective\":"<<fixed_cost<<",\"dp_leaf_bytes\":"<<dp_leaf<<",\"fixed_leaf_bytes\":"<<fixed_leaf<<",\"internal_index_bytes\":"<<internal_dp<<",\"pool_bytes\":"<<dp.pool_meta.stored_bytes<<",\"edge_count\":"<<edge_count<<",\"invalid_edges\":"<<invalid<<",\"states\":"<<states<<",\"transitions\":"<<transitions<<",\"window_pages\":"<<W<<",\"max_span\":"<<span<<",\"zstd_version\":"<<json_string(ZSTD_versionString())<<",\"seconds\":"<<seconds_since(began)<<"}\n";return 0;
}
