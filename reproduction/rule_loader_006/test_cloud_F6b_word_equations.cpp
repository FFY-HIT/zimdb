#define ZIMDB_PROGRAM_LOAD_LIBRARY 1
#include "/mnt/zimdb-newhost/rule-loader-006/source006_F6b/program_load.cpp"

int main(){try{
    auto labels=[](std::string s){std::string out;for(char c:s){out.push_back(1);out.push_back(c);}return out;};
    std::vector<std::string>short_words={""},contexts={""};
    for(unsigned n=1;n<=2;++n)for(unsigned bits=0;bits<(1U<<n);++bits){std::string s;for(unsigned k=0;k<n;++k)s.push_back((bits>>k)&1?'b':'a');short_words.push_back(labels(s));}
    for(unsigned n=1;n<=6;++n)for(unsigned bits=0;bits<(1U<<n);++bits){std::string s;for(unsigned k=0;k<n;++k)s.push_back((bits>>k)&1?'b':'a');contexts.push_back(labels(s));}
    std::vector<RuleBody>bodies;
    for(const auto&a:short_words){bodies.push_back({1,60,std::string("L")+a+std::string(1,'\0')});
        for(const auto&b:short_words){Bytes bytes={'R'};put_varint(bytes,a.size());bytes.insert(bytes.end(),a.begin(),a.end());bytes.insert(bytes.end(),b.begin(),b.end());bytes.push_back(0);bodies.push_back({1,60,rule_bytes_key(bytes)});}}
    uint64_t pairs=0,comparisons=0,exceptions=0;
    for(const auto&old:bodies)for(const auto&target:bodies){
        RuleCounts counts{{old,2}};RuleBase base(counts,counts,labels("a"));RuleWork work;auto family=rule_build_context_family(base,target,work);++pairs;exceptions+=family.exceptions.size();
        bool same=!(old<target)&&!(target<old);
        for(const auto&c:contexts){if(c.empty()&&(old.encoded[0]=='R'||target.encoded[0]=='R'))continue;
            bool exact=rule_expand_raw(c,old.encoded)==rule_expand_raw(c,target.encoded);
            bool classified=same||family.exceptions.count(c);
            require(exact==classified,"word-equation classification differs from independent concrete concatenation");++comparisons;
        }
    }
    // A long, nonprimitive period must not lose any valid wire-label residue.
    std::string aa=labels("aa"),root(1,'\0');RuleSegments x{true,aa,root},y{true,"",aa+root};std::unordered_set<std::string>found;rule_periodic_exceptions(found,x,y);
    for(unsigned n=1;n<=100;++n){auto c=labels(std::string(n,'a'));require(found.count(c)==1,"nonprimitive periodic context omitted");}
    std::cout<<"{\"status\":\"PASS_F6_EXHAUSTIVE_WORD_EQUATION_FIXTURE\",\"body_pairs\":"<<pairs<<",\"concrete_context_comparisons\":"<<comparisons<<",\"total_exception_entries\":"<<exceptions<<",\"long_nonprimitive_contexts\":100,\"not_CZDS_performance\":true}\n";
    return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
