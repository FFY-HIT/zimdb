// Independent workload construction and EXACT touched-owner multiset verifier.
// The source has exactly one full RR per line (separately checked wc -l).
#include <ldns/ldns.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
namespace fs=std::filesystem;
void check(bool b,const std::string&s){if(!b)throw std::runtime_error(s);}
std::string hx(const std::string&s){static const char*d="0123456789abcdef";std::string b; b.reserve(2*s.size());for(unsigned char c:s){b+=d[c>>4];b+=d[c&15];}return b;}
std::string unhex(const std::string&s){check(s.size()%2==0,"odd hex");std::string b;auto n=[](char x){if(x>='0'&&x<='9')return x-'0';if(x>='a'&&x<='f')return x-'a'+10;throw std::runtime_error("bad hex");};for(size_t i=0;i<s.size();i+=2)b.push_back(char(n(s[i])*16+n(s[i+1])));return b;}
uint16_t u16(const std::string&s,size_t p){check(p+2<=s.size(),"short u16");return uint8_t(s[p])*256+uint8_t(s[p+1]);}
size_t end_name(const std::string&w){size_t p=0;for(;;){check(p<w.size(),"short name");uint8_t n=w[p++];check(n<=63&&n<=w.size()-p,"bad label");if(!n)return p;p+=n;}}
std::string ownerkey(const std::string&w){size_t p=0;std::vector<std::string> labels;for(;;){check(p<w.size(),"short owner");unsigned n=uint8_t(w[p++]);if(!n)break;check(n<=63&&n<=w.size()-p,"bad owner");labels.push_back(w.substr(p,n));p+=n;}check(!labels.empty()&&labels.back()=="com","owner outside com");labels.pop_back();std::string out;for(auto it=labels.rbegin();it!=labels.rend();++it){for(unsigned char c:*it){if(c<254)out+=char(c+1);else{out+=char(255);out+=char(c-253);}}out+='\0';}return out;}
uint64_t fnv(const std::string&s){uint64_t h=14695981039346656037ULL;for(unsigned char c:s){h^=c;h*=1099511628211ULL;}return h;}
std::string canonical(const std::string&line){ldns_rr*r=nullptr;auto st=ldns_rr_new_frm_str(&r,line.c_str(),0,nullptr,nullptr);check(st==LDNS_STATUS_OK&&r,"source parse: "+std::string(ldns_get_errorstr_by_id(st)));ldns_rr2canonical(r);uint8_t*w=nullptr;size_t n=0;st=ldns_rr2wire(&w,r,LDNS_SECTION_ANSWER,&n);ldns_rr_free(r);check(st==LDNS_STATUS_OK&&w,"source RR wire");std::string out(reinterpret_cast<char*>(w),n);free(w);return out;}
std::string nametextwire(const std::string&s){std::string out;size_t p=0;while(p<s.size()){auto e=s.find('.',p);check(e!=std::string::npos&&e-p<=63,"new name");if(e==p)break;out+=char(e-p);out+=s.substr(p,e-p);p=e+1;}out+='\0';return out;}
void write32(std::ostream&out,uint32_t n){for(unsigned i=0;i<4;++i)out.put(char(n>>(8*i)));}
void write64(std::ostream&out,uint64_t n){for(unsigned i=0;i<8;++i)out.put(char(n>>(8*i)));}
bool read32(std::istream&in,uint32_t&n){char b[4];in.read(b,4);if(in.gcount()==0)return false;check(in.gcount()==4,"short oracle length");n=0;for(unsigned i=0;i<4;++i)n|=uint32_t(uint8_t(b[i]))<<(8*i);return true;}
std::string raw_owner(const std::string&line){auto e=line.find_first_of(" \t");check(e!=std::string::npos,"non-RR source line");std::string s=line.substr(0,e);for(char&c:s)if(c>='A'&&c<='Z')c+=32;return s;}
bool eligible(uint16_t t){return t==1||t==2||t==28||t==43||t==46;}
struct Row{uint64_t line;uint16_t type;std::string old,next,key,rawname;};
std::string newwire(const std::string&w,uint64_t id,uint64_t aidx){size_t p=end_name(w);uint16_t t=u16(w,p);check(eligible(t),"new type");std::string d=w.substr(p+10);
 if(t==2)d=nametextwire("u"+std::to_string(id)+".zim-crud.invalid.");
 else if(t==1){check(aidx<131072,"A test range exhausted");d=std::string({char(198),char(18+(aidx>>16)),char(aidx>>8),char(aidx)});}
 else if(t==28){d=std::string(16,'\0');d[0]=0x20;d[1]=1;d[2]=0x0d;d[3]=char(0xb8);for(unsigned i=0;i<8;++i)d[15-i]=char(id>>(8*i));}
 else if(t==43){check(d.size()>=12,"short DS");for(unsigned i=0;i<8;++i)d[d.size()-1-i]=char((id^0xd070072026ULL)>>(8*i));}
 else {check(d.size()>19,"short RRSIG");d.back()^=char(0x80);}
 std::string out=w.substr(0,p+10);out[p+8]=char(d.size()>>8);out[p+9]=char(d.size());out+=d;check(out!=w,"unchanged modification");return out;
}
void generate(const fs::path&source,const fs::path&out){
 check(!fs::exists(out),"generation output must be fresh");fs::create_directories(out);
 constexpr uint64_t N=441290102, SEED=20261204001ULL, CANDIDATES=1200000, KEEP=1000000;
 std::mt19937_64 rng(SEED);std::uniform_int_distribution<uint64_t> dist(0,N-1);std::unordered_set<uint64_t> selected;selected.reserve(CANDIDATES*2);while(selected.size()<CANDIDATES)selected.insert(dist(rng));
 std::vector<Row> rows;rows.reserve(CANDIDATES);std::ifstream in(source);check(bool(in),"open full COM");std::string line;uint64_t rank=0;
 while(std::getline(in,line)){if(selected.find(rank)!=selected.end()){auto w=canonical(line);auto t=u16(w,end_name(w));if(eligible(t))rows.push_back({rank,t,std::move(w),{},{},raw_owner(line)});}++rank;if(rank%50000000==0)std::cerr<<"sample_lines "<<rank<<'\n';}
 check(in.eof()&&!in.bad()&&rank==N,"source line-count changed");check(rows.size()>=KEEP,"not enough eligible random candidates");size_t eligible_candidates=rows.size();std::shuffle(rows.begin(),rows.end(),rng);rows.resize(KEEP);
 std::unordered_set<std::string> unique_wires,names;unique_wires.reserve(KEEP*2);names.reserve(KEEP*2);uint64_t aidx=0;
 std::ofstream sample(out/"sample.bin",std::ios::binary);sample.write("CZS00701",8);
 for(size_t i=0;i<rows.size();++i){auto&r=rows[i];check(unique_wires.insert(r.old).second,"duplicate selected source RR; no silent coalescing");r.key=ownerkey(r.old);r.next=newwire(r.old,i+1,r.type==1?aidx++:0);names.insert(r.rawname);write64(sample,r.line);write32(sample,r.old.size());sample.write(r.old.data(),r.old.size());write32(sample,r.next.size());sample.write(r.next.data(),r.next.size());}
 sample.close();check(bool(sample),"sample output");selected.clear();unique_wires.clear();
 // SECOND whole-source pass: an independent baseline oracle contains ALL RRs
 // at every touched owner, not just the records selected for modification.
 std::ofstream oracle(out/"base_oracle.bin",std::ios::binary);oracle.write("CZO00701",8);in.clear();in.seekg(0);rank=0;uint64_t oracle_records=0;
 while(std::getline(in,line)){if(names.find(raw_owner(line))!=names.end()){auto w=canonical(line);write32(oracle,w.size());oracle.write(w.data(),w.size());++oracle_records;}++rank;if(rank%50000000==0)std::cerr<<"oracle_lines "<<rank<<'\n';}
 oracle.close();check(in.eof()&&!in.bad()&&rank==N&&oracle,"oracle output/input");
 std::ofstream meta(out/"MANIFEST_GENERATOR.json");meta<<"{\"seed\":"<<SEED<<",\"source_lines\":"<<N<<",\"random_candidate_lines\":"<<CANDIDATES<<",\"eligible_candidates\":"<<eligible_candidates<<",\"sample_records\":"<<rows.size()<<",\"sample_owner_texts\":"<<names.size()<<",\"oracle_records\":"<<oracle_records<<",\"batch_logical_operations\":100,\"sampling\":\"uniform without replacement among eligible source records, conditional on enough candidates\",\"cells\":[";
 bool comma=false;for(uint64_t count:{10000ULL,100000ULL,500000ULL,1000000ULL}){
  std::map<unsigned,uint64_t> types;std::array<uint64_t,64> shards{};std::set<std::string> keys;
  for(size_t i=0;i<count;++i){types[rows[i].type]++;shards[fnv(rows[i].key)%64]++;keys.insert(rows[i].key);}
  for(const std::string op:{"insert","delete","modify"}){
   std::string filename=op+"_"+std::to_string(count)+".tsv";std::ofstream trace(out/filename);
   for(size_t i=0;i<count;++i){const auto&r=rows[i];if(op!="insert")trace<<"-\t"<<hx(r.old)<<'\n';if(op!="delete")trace<<"+\t"<<hx(r.next)<<'\n';if((i+1)%100==0)trace<<"C\t"<<(i+1)<<'\n';}trace.close();check(bool(trace),"trace output");
   if(comma)meta<<',';comma=true;meta<<"{\"operation\":\""<<op<<"\",\"count\":"<<count<<",\"trace\":\""<<filename<<"\",\"owners\":"<<keys.size()<<",\"type_counts\":{";bool tc=false;for(auto&[t,n]:types){if(tc)meta<<',';tc=true;meta<<'"'<<t<<"\":"<<n;}meta<<"},\"owner_shard_operation_counts\":[";for(size_t i=0;i<64;++i){if(i)meta<<',';meta<<shards[i];}meta<<"]}";
  }
 }
 meta<<"]}\n";meta.close();check(bool(meta),"manifest output");std::cout<<"{\"status\":\"GENERATED_PENDING_VERIFY\",\"sample_records\":"<<rows.size()<<",\"oracle_records\":"<<oracle_records<<"}\n";
}
using Counter=std::unordered_map<std::string,int64_t>;
void verify(const fs::path&oracle_path,const fs::path&trace_path){
 std::ifstream trace(trace_path);check(bool(trace),"verify trace");std::vector<std::pair<bool,std::string>>ops;std::unordered_map<std::string,Counter> expected;std::string line;uint64_t commits=0;
 while(std::getline(trace,line)){if(line.empty()||line[0]=='#')continue;if(line[0]=='C'){++commits;continue;}check(line.size()>2&&line[1]=='\t'&&(line[0]=='+'||line[0]=='-'),"trace op");auto w=unhex(line.substr(2));expected.try_emplace(ownerkey(w));ops.emplace_back(line[0]=='+',std::move(w));}
 check(trace.eof()&&!trace.bad(),"trace read");std::ifstream oracle(oracle_path,std::ios::binary);char magic[8];oracle.read(magic,8);check(oracle.gcount()==8&&!memcmp(magic,"CZO00701",8),"oracle magic");uint32_t n;uint64_t source_records=0;
 while(read32(oracle,n)){check(n<=66000&&n>=11,"oracle RR bound");std::string w(n,'\0');oracle.read(w.data(),n);check(size_t(oracle.gcount())==n,"oracle RR short");auto it=expected.find(ownerkey(w));if(it!=expected.end()){it->second[w]++;++source_records;}}
 for(auto&[add,w]:ops){auto&c=expected.at(ownerkey(w));auto it=c.find(w);if(add){check(it==c.end(),"new record already exists: DNS set / multiset mismatch");c.emplace(w,1);}else{check(it!=c.end()&&it->second==1,"delete missing or duplicate RR");c.erase(it);}}
 ops.clear();ops.shrink_to_fit();std::unordered_set<std::string>seen;Counter actual;std::string current;bool have=false;uint64_t records=0;
 auto finish=[&]{if(!have)return;auto it=expected.find(current);check(it!=expected.end(),"unexpected recovered owner");check(actual==it->second,"EXACT recovered RR multiset mismatch owner="+hx(current));check(seen.insert(current).second,"duplicate owner output");actual.clear();};
 while(std::getline(std::cin,line)){if(line.empty())continue;if(line[0]=='{'){std::cerr<<line<<'\n';continue;}if(line.rfind("OWNER\t",0)==0){finish();current=unhex(line.substr(6));have=true;}else if(line.rfind("RR\t",0)==0){check(have,"RR before owner");auto e=line.find('\t',3);check(e!=std::string::npos,"RR state line");uint64_t count=std::stoull(line.substr(3,e-3));check(count>0&&count<=1000000,"state multiplicity");auto w=unhex(line.substr(e+1));check(ownerkey(w)==current,"RR owner mismatch");actual[w]+=count;records+=count;}else throw std::runtime_error("unexpected state output");}
 finish();check(!std::cin.bad()&&seen.size()==expected.size(),"missing recovered owner");std::cout<<"{\"status\":\"PASS_EXACT_TOUCHED_OWNER_MULTISET\",\"owners\":"<<seen.size()<<",\"records\":"<<records<<",\"baseline_oracle_records\":"<<source_records<<",\"committed_batches\":"<<commits<<",\"oracle_scope\":\"all source RRs at every touched owner; not an all-untouched-owner scan\"}\n";
}
int main(int argc,char**argv){try{check(argc==4,"usage: com_trace_007 generate SOURCE OUT | verify ORACLE TRACE < STATE");if(std::string(argv[1])=="generate")generate(argv[2],argv[3]);else if(std::string(argv[1])=="verify")verify(argv[2],argv[3]);else check(false,"unknown mode");return 0;}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
