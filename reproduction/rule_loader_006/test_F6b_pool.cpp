#define ZIMDB_PROGRAM_LOAD_LIBRARY 1
#include "optimization_source_F6b/program_load.cpp"

int main(int argc,char**argv){try{
    require(argc==2,"fixture path required");
    std::string path=argv[1];require(!std::filesystem::exists(path),"fresh fixture only");
    FILE*f=std::fopen(path.c_str(),"wb");syscheck(f!=nullptr,"create fixture");
    ImageHeader h{};write_all(f,reinterpret_cast<const uint8_t*>(&h),sizeof(h));
    NsPoolBuilder builder(4096);std::vector<std::string>expected;uint32_t random=0x4a3b2c1d;
    for(uint32_t i=0;i<1000;++i){Bytes entry(4096);
        for(size_t j=0;j<entry.size();++j){random^=random<<13;random^=random>>17;random^=random<<5;entry[j]=i<500?static_cast<uint8_t>('a'+i%23):static_cast<uint8_t>(random);}
        for(unsigned j=0;j<4;++j)entry[j]=static_cast<uint8_t>(i>>(8*j));
        uint32_t id=0;require(builder.intern_tagged(entry,id,'T')&&id==i,"fixture dictionary ID");
        expected.push_back(std::string("T")+std::string(reinterpret_cast<const char*>(entry.data()),entry.size()));
    }
    auto meta=builder.write(f);require(meta.blocks>16,"fixture must exceed old direct cache");
    require(std::fflush(f)==0,"flush fixture");auto length=std::ftell(f);require(length>0,"fixture length");std::fclose(f);
    std::ifstream input(path,std::ios::binary);Bytes image((std::istreambuf_iterator<char>(input)),{});
    require(image.size()==static_cast<size_t>(length),"read fixture");
    std::memcpy(h.reserved+sizeof(CowIndexMeta),&meta,sizeof(meta));
    NsPoolReader memo(image.data(),image.size(),h,nullptr,true),old(image.data(),image.size(),h,nullptr,false);
    for(unsigned round=0;round<20;++round)for(uint32_t k=0;k<1000;++k){uint32_t id=(k*37)%1000;
        require(memo.lookup(id)==expected[id]&&old.lookup(id)==expected[id],"cache bytes changed");}
    auto ms=memo.rule_retention_stats(),os=old.rule_retention_stats();
    require(ms[0]&& !os[0] && ms[1]==meta.blocks && memo.rule_pool_block_misses==meta.blocks,"once per requested block");
    require(old.rule_pool_block_misses>memo.rule_pool_block_misses&&ms[3]<=9*1024*1024,"decode/memory bound");
    unsigned rejects=0;
    for(auto*reader:{&memo,&old}){try{(void)reader->lookup(1000);}catch(const std::exception&){++rejects;}}
    unsigned raw_blocks=0,zstd_blocks=0;
    for(uint64_t b=0;b<meta.blocks;++b){NsPoolBlock d{};std::memcpy(&d,image.data()+meta.directory_offset+b*sizeof(d),sizeof(d));if(d.codec==0)++raw_blocks;else ++zstd_blocks;}
    require(raw_blocks&&zstd_blocks,"both raw and compressed paths required");
    NsPoolBlock first{};std::memcpy(&first,image.data()+meta.directory_offset,sizeof(first));
    auto corrupt=image;corrupt[first.offset]^=0x55;
    for(bool retain:{false,true}){try{NsPoolReader bad(corrupt.data(),corrupt.size(),h,nullptr,retain);(void)bad.lookup(0);}catch(const std::exception&){++rejects;}}
    require(rejects==4,"invalid-ID/corruption checks retained");
    // An atypical descriptor set that the old constructor accepts cannot cause
    // an unbounded retained allocation. It is not claimed to be a valid image.
    auto atypical=image;auto ah=h;auto am=meta;
    for(uint64_t b=0;b<am.blocks;++b){NsPoolBlock d{};auto at=am.directory_offset+b*sizeof(d);std::memcpy(&d,atypical.data()+at,sizeof(d));d.decoded_size=256*1024;std::memcpy(atypical.data()+at,&d,sizeof(d));}
    am.directory_checksum=checksum(atypical.data()+am.directory_offset,am.blocks*sizeof(NsPoolBlock));std::memcpy(ah.reserved+sizeof(CowIndexMeta),&am,sizeof(am));
    NsPoolReader fallback(atypical.data(),atypical.size(),ah,nullptr,true);
    require(!fallback.rule_retention_stats()[0],"oversized declared payload must fall back");
    std::cout<<"{\"status\":\"PASS_DEMAND_POOL_MEMO_BYTES_BOUND_AND_REJECTIONS\",\"lookups_each\":20000,\"blocks\":"<<meta.blocks<<",\"raw_blocks\":"<<raw_blocks<<",\"zstd_blocks\":"<<zstd_blocks<<",\"memo_decode_events\":"<<memo.rule_pool_block_misses<<",\"old_decode_events\":"<<old.rule_pool_block_misses<<",\"memo_decoded_bytes\":"<<memo.rule_pool_raw_decoded_bytes<<",\"old_decoded_bytes\":"<<old.rule_pool_raw_decoded_bytes<<",\"memo_live_decoded_bytes\":"<<ms[3]<<",\"rejections\":"<<rejects<<",\"oversized_descriptor_fallback\":true}\n";
    return 0;
}catch(const std::exception&e){std::cerr<<"ERROR "<<e.what()<<'\n';return 1;}}
