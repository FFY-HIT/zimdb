// Append-only bounded shared NS RR-multiset dictionary with independently
// compressed blocks. It is part of the image, never an external dependency.
#pragma pack(push,1)
struct NsPoolMeta {
    char magic[8];
    uint64_t directory_offset,entries,blocks,directory_checksum;
    uint64_t stored_bytes,raw_bytes,reserved;
};
struct NsPoolBlock {
    uint32_t first_id,count;
    uint64_t offset;
    uint32_t encoded_size,decoded_size,codec,reserved;
    uint64_t checksum;
};
#pragma pack(pop)
static_assert(sizeof(NsPoolMeta)==64 && sizeof(NsPoolBlock)==40,"NS pool layouts");
static_assert(sizeof(CowIndexMeta)+sizeof(NsPoolMeta)<=sizeof(ImageHeader::reserved),"pool header fits");

#ifndef ZIMDB_VIEW_INTERN
#define ZIMDB_VIEW_INTERN 0
#endif
#ifndef ZIMDB_POOL_FINGERPRINT_BITS
#define ZIMDB_POOL_FINGERPRINT_BITS 64
#endif
#ifndef ZIMDB_NS_DEFINITION_MEMO
#define ZIMDB_NS_DEFINITION_MEMO 1
#endif
#ifndef ZIMDB_LITERAL_NS_FASTPATH
#define ZIMDB_LITERAL_NS_FASTPATH 1
#endif
#ifndef ZIMDB_WORD_HASH
#define ZIMDB_WORD_HASH 1
#endif
static_assert(ZIMDB_POOL_FINGERPRINT_BITS>=0&&ZIMDB_POOL_FINGERPRINT_BITS<=64,"pool fingerprint bit bound");

class NsPoolBuilder {
public:
    explicit NsPoolBuilder(uint32_t limit,bool existing_only=false):limit_(limit),existing_only_(existing_only) {
#if ZIMDB_VIEW_INTERN
        view_ids_.reserve(limit);
#else
        ids_.reserve(limit);
#endif
    }
    void remember_existing(uint32_t id,std::string_view entry) {
        require(existing_only_ && !entry.empty() && (entry[0]=='S'||entry[0]=='T'),"invalid existing pool capture");
        auto range=existing_ids_.equal_range(identity_fingerprint(entry,-1));
        for(auto it=range.first;it!=range.second;++it)if(it->second.first==entry){require(it->second.second==id,"ambiguous existing pool identity");return;}
        require(existing_ids_.size()<65536 && entry.size()<=8*1024*1024-existing_raw_,"captured pool bound");
        existing_ids_.emplace(identity_fingerprint(entry,-1),std::make_pair(std::string(entry),id));existing_raw_+=entry.size();
    }
    bool seal_for_parallel() {
        // Frozen dictionary: both interning backends become read-only before
        // worker submission. Exact byte comparison still resolves hash collisions.
        if(!sealed_&&tagged_counts_[0]>=limit_/2&&tagged_counts_[1]>=limit_/2)sealed_=true;
        return sealed_;
    }
    void freeze(){sealed_=true;}
    size_t frozen_entries()const{require(sealed_,"construction dictionary not frozen");return entries_.size();}
    const std::string& frozen_entry(uint32_t id)const{require(sealed_&&id<entries_.size(),"frozen construction ID out of range");return entries_[id];}
    void prepare_literal_groups();
    bool literal_ns_group(const std::vector<Record>&records,size_t first,size_t last,const std::string&relative,uint32_t&id)const;
    struct BodyOccurrence{std::string_view body;uint64_t multiplicity;};
    bool literal_ns_bodies(const std::vector<BodyOccurrence>&rows,const std::string&key,uint32_t flags,uint32_t&id)const;
    struct ProgramStats{uint32_t members=0;uint64_t occurrences=0,fixed_target_bytes=0,relative_targets=0;};
    void prepare_program_statistics();
    const ProgramStats&program_statistics(uint32_t id)const{require(id<program_statistics_.size()&&program_statistics_[id].members,"invalid frozen NS program");return program_statistics_[id];}
    uint64_t program_estimate(uint32_t id,const std::string&key)const{
        const auto&s=program_statistics(id);uint64_t relative=key.size();
        for(size_t i=0;i<key.size();++i)if(static_cast<uint8_t>(key[i])==255){require(i+1<key.size(),"truncated compact owner escape");++i;--relative;}
        return uint64_t(s.members)*(40+key.size())+s.fixed_target_bytes+s.relative_targets*relative;
    }
    bool intern(const Bytes& bytes,uint32_t& id) {
#if ZIMDB_VIEW_INTERN
        return intern_span(std::string_view(reinterpret_cast<const char*>(bytes.data()),bytes.size()),id,-1);
#else

        std::string identity(reinterpret_cast<const char*>(bytes.data()),bytes.size());
        auto found=ids_.find(identity);
        if(found!=ids_.end()){id=found->second;return true;}
        if(ids_.size()>=limit_ || bytes.size()>8*1024*1024-raw_)return false;
        id=entries_.size();raw_+=bytes.size();
        ids_.emplace(identity,id);entries_.push_back(std::move(identity));return true;
    #endif
    }
    bool intern_tagged(const Bytes& bytes,uint32_t& id,char tag) {
        require(tag=='S'||tag=='T',"invalid pool namespace");
        if(existing_only_) {
            std::string_view body(reinterpret_cast<const char*>(bytes.data()),bytes.size());auto range=existing_ids_.equal_range(identity_fingerprint(body,static_cast<unsigned char>(tag)));
            for(auto it=range.first;it!=range.second;++it){const auto&identity=it->second.first;if(identity.size()==bytes.size()+1&&identity.front()==tag&&(bytes.empty()||std::memcmp(identity.data()+1,bytes.data(),bytes.size())==0)){id=it->second.second;++existing_hits;return true;}}
            return false;
        }
#if !ZIMDB_VIEW_INTERN
        if(sealed_){
            Bytes tagged;tagged.reserve(bytes.size()+1);tagged.push_back(tag);
            tagged.insert(tagged.end(),bytes.begin(),bytes.end());
            std::string identity(reinterpret_cast<const char*>(tagged.data()),tagged.size());
            const auto&readonly_ids=ids_;auto found=readonly_ids.find(identity);
            if(found==readonly_ids.end())return false;
            id=found->second;return true;
        }
#endif
#if ZIMDB_VIEW_INTERN
        return intern_span(std::string_view(reinterpret_cast<const char*>(bytes.data()),bytes.size()),id,static_cast<unsigned char>(tag));
#else

        require(tag=='S'||tag=='T',"invalid pool namespace");
        Bytes tagged;tagged.reserve(bytes.size()+1);tagged.push_back(tag);
        tagged.insert(tagged.end(),bytes.begin(),bytes.end());
        std::string identity(reinterpret_cast<const char*>(tagged.data()),tagged.size());
        auto found=ids_.find(identity);
        if(found!=ids_.end()){id=found->second;return true;}
        size_t family=tag=='S'?0:1;
        if(tagged_counts_[family]>=limit_/2)return false;
        if(!intern(tagged,id))return false;
        ++tagged_counts_[family];return true;
    #endif
    }
    NsPoolMeta write(FILE* output)const {
        require(!existing_only_,"existing pool is never rewritten");
        NsPoolMeta meta{};std::memcpy(meta.magic,"ZIMNSP1\0",8);
        meta.entries=entries_.size();meta.raw_bytes=raw_;
        std::vector<NsPoolBlock>directory;
        Bytes raw;uint32_t first=0,count=0;
        auto flush=[&]{
            if(!count)return;
            require(raw.size()<=kMaxPage,"NS pool block exceeds hard bound");
            Bytes compressed(ZSTD_compressBound(raw.size()));
            size_t n=independent_zstd_compress(compressed.data(),compressed.size(),raw.data(),raw.size(),3);
            require(!ZSTD_isError(n),"NS pool compression failed");compressed.resize(n);
            bool use=compressed.size()<raw.size();const Bytes& stored=use?compressed:raw;
            off_t offset=::ftello(output);syscheck(offset>=0,"pool block offset");
            NsPoolBlock block{first,count,static_cast<uint64_t>(offset),static_cast<uint32_t>(stored.size()),
                static_cast<uint32_t>(raw.size()),use?2U:0U,0,checksum(raw.data(),raw.size())};
            write_all(output,stored.data(),stored.size());directory.push_back(block);
            meta.stored_bytes+=stored.size();first+=count;count=0;raw.clear();
        };
        for(const auto& entry:entries_){
            Bytes frame;put_varint(frame,entry.size());frame.insert(frame.end(),entry.begin(),entry.end());
            if(count&&raw.size()+frame.size()>65536)flush();
            raw.insert(raw.end(),frame.begin(),frame.end());++count;
        }
        flush();off_t offset=::ftello(output);syscheck(offset>=0,"pool directory offset");
        meta.directory_offset=offset;meta.blocks=directory.size();
        meta.directory_checksum=checksum(reinterpret_cast<const uint8_t*>(directory.data()),directory.size()*sizeof(NsPoolBlock));
        write_all(output,directory.data(),directory.size()*sizeof(NsPoolBlock));
        meta.stored_bytes+=directory.size()*sizeof(NsPoolBlock);
        return meta;
    }
    uint64_t existing_hits=0;
    size_t captured_entries()const{return existing_ids_.size();}
    size_t captured_raw_bytes()const{return existing_raw_;}
private:
    uint32_t limit_;
    bool existing_only_=false;
    size_t existing_raw_=0;
    std::unordered_multimap<uint64_t,std::pair<std::string,uint32_t>>existing_ids_;
    static uint64_t identity_fingerprint(std::string_view bytes,int tag){
#if ZIMDB_WORD_HASH
        std::string_view tail=bytes;uint64_t first=256;if(tag>=0)first=static_cast<unsigned char>(tag);else if(!tail.empty()){first=static_cast<unsigned char>(tail.front());tail.remove_prefix(1);}uint64_t hash=std::hash<std::string_view>{}(tail)^((first+1)*0x9e3779b97f4a7c15ULL);
#else
        uint64_t hash=14695981039346656037ULL;if(tag>=0){uint8_t b=static_cast<uint8_t>(tag);hash=checksum_continue(hash,&b,1);}hash=checksum_continue(hash,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size());
#endif
#if ZIMDB_POOL_FINGERPRINT_BITS < 64
        hash&=(uint64_t{1}<<ZIMDB_POOL_FINGERPRINT_BITS)-1;
#endif
        return hash;
    }
    struct LiteralGroup{uint32_t id;std::vector<Record>rows;};
    std::vector<LiteralGroup>literal_groups_;
    std::unordered_multimap<uint64_t,uint32_t>literal_ids_;
    bool literals_prepared_=false;
    std::vector<ProgramStats>program_statistics_;
    static uint64_t literal_hash(const std::vector<Record>&records,size_t first,size_t last);
    bool sealed_=false;
    std::array<uint32_t,2>tagged_counts_{};
    uint64_t raw_=0;
#if ZIMDB_VIEW_INTERN
    std::unordered_multimap<uint64_t,uint32_t>view_ids_;
    bool intern_span(std::string_view bytes,uint32_t&id,int tag){
#if ZIMDB_WORD_HASH
        std::string_view tail=bytes;uint64_t first=256;
        if(tag>=0)first=static_cast<unsigned char>(tag);
        else if(!tail.empty()){first=static_cast<unsigned char>(tail.front());tail.remove_prefix(1);}
        // Identical virtual tagged bytes hash identically even when supplied
        // through the generic intern API. Equality remains a full byte check.
        uint64_t hash=std::hash<std::string_view>{}(tail)^((first+1)*0x9e3779b97f4a7c15ULL);
#else
        uint64_t hash=14695981039346656037ULL;
        if(tag>=0){uint8_t byte=static_cast<uint8_t>(tag);hash=checksum_continue(hash,&byte,1);}
        hash=checksum_continue(hash,reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size());
#endif
#if ZIMDB_POOL_FINGERPRINT_BITS < 64
        hash&=(uint64_t{1}<<ZIMDB_POOL_FINGERPRINT_BITS)-1;
#endif
        const auto& readonly_view_ids=view_ids_;
        auto candidates=readonly_view_ids.equal_range(hash);
        size_t prefix=tag>=0?1:0,required=bytes.size()+prefix;
        for(auto it=candidates.first;it!=candidates.second;++it){
            const auto&entry=entries_[it->second];
            if(entry.size()==required&&(!prefix||static_cast<unsigned char>(entry[0])==tag)&&
               (!bytes.size()||std::memcmp(entry.data()+prefix,bytes.data(),bytes.size())==0)){
                id=it->second;return true;
            }
        }
        if(sealed_)return false;
        size_t family=tag=='S'?0:1;
        if(prefix&&tagged_counts_[family]>=limit_/2)return false;
        if(entries_.size()>=limit_||required>8*1024*1024-raw_)return false;
        id=entries_.size();std::string entry;entry.reserve(required);
        if(prefix)entry.push_back(static_cast<char>(tag));
        entry.append(bytes.data(),bytes.size());
        raw_+=required;entries_.push_back(std::move(entry));view_ids_.emplace(hash,id);
        if(prefix)++tagged_counts_[family];
        return true;
    }
#else
    std::unordered_map<std::string,uint32_t>ids_;
#endif
    std::vector<std::string>entries_;
};

class NsPoolReader {
public:
    NsPoolReader(const uint8_t* data,uint64_t committed,const ImageHeader& header,const NsPoolBuilder*construction=nullptr,bool retain_decoded_blocks=false):data_(data),committed_(committed){
        std::memcpy(&meta_,header.reserved+sizeof(CowIndexMeta),sizeof(meta_));
        require(std::memcmp(meta_.magic,"ZIMNSP1\0",8)==0 && meta_.entries<=65536 &&
            meta_.blocks<=meta_.entries && meta_.raw_bytes<=8*1024*1024 &&
            meta_.directory_offset>=sizeof(ImageHeader) && meta_.directory_offset<=committed_ &&
            meta_.blocks<=(committed_-meta_.directory_offset)/sizeof(NsPoolBlock),"invalid NS pool header");
        auto* directory=data_+meta_.directory_offset;
        require(checksum(directory,meta_.blocks*sizeof(NsPoolBlock))==meta_.directory_checksum,"NS pool directory checksum");
        uint64_t next=0,stored=meta_.blocks*sizeof(NsPoolBlock),decoded_total=0;
        for(uint64_t i=0;i<meta_.blocks;++i){
            auto b=block(i);
            require(b.first_id==next && b.count && b.count<=meta_.entries-next &&
                b.offset>=sizeof(ImageHeader) && b.offset<=meta_.directory_offset &&
                b.encoded_size<=meta_.directory_offset-b.offset && b.decoded_size && b.decoded_size<=kMaxPage &&
                (b.codec==0||b.codec==2),"invalid NS pool block descriptor");
            next+=b.count;stored+=b.encoded_size;decoded_total+=b.decoded_size;
        }
        require(next==meta_.entries && stored==meta_.stored_bytes,"NS pool accounting mismatch");
        // Retain only this immutable snapshot and only under an explicit payload bound.
        // Descriptor checks above remain identical; atypical pools keep the old cache.
        retained_enabled_=retain_decoded_blocks&&decoded_total<=9*1024*1024;
        if(retained_enabled_)retained_.resize(meta_.blocks);
#if ZIMDB_RULE_LOADER
        rule_pool_seen_.assign(meta_.blocks,false);
#endif
        if(construction){
            require(construction->frozen_entries()==meta_.entries,"construction dictionary size mismatch");
            // Exact one-time binding, not an assumption that equal entry counts
            // imply equal dictionaries. Subsequent build-time lookups may reuse
            // the already resident immutable definitions instead of decoding
            // their just-written compressed copies.
            for(uint32_t id=0;id<meta_.entries;++id)require(lookup(id)==construction->frozen_entry(id),"construction dictionary byte mismatch");
            construction_=construction;
        }
    }
    std::string lookup(uint32_t id)const {
#if ZIMDB_RULE_LOADER
        ++rule_pool_lookups;
#endif
        require(id<meta_.entries,"NS pool ID out of range");
        if(construction_){const auto&entry=construction_->frozen_entry(id);if(capture_)capture_->remember_existing(id,entry);return entry;}
        uint64_t lo=0,hi=meta_.blocks;
        while(lo+1<hi){uint64_t mid=lo+(hi-lo)/2;if(block(mid).first_id<=id)lo=mid;else hi=mid;}
        NsPoolBlock b=block(lo);
        require(id>=b.first_id && id-b.first_id<b.count,"NS pool ID gap");
        if(retained_enabled_&&!retained_[lo])retained_[lo]=std::make_unique<Cache>();
        Cache& cache=retained_enabled_?*retained_[lo]:cache_[lo%cache_.size()];
#if ZIMDB_RULE_LOADER
        if(!rule_pool_seen_[lo]){rule_pool_seen_[lo]=true;++rule_pool_unique_blocks;}
        if(cache.number==lo)++rule_pool_cache_hits;
#endif
        if(cache.number!=lo){
#if ZIMDB_RULE_LOADER
            ++rule_pool_block_misses;rule_pool_encoded_accessed_bytes+=b.encoded_size;rule_pool_raw_decoded_bytes+=b.decoded_size;
#endif
            cache.raw.resize(b.decoded_size);
            if(b.codec==0){require(b.encoded_size==b.decoded_size,"raw NS block length");
                std::memcpy(cache.raw.data(),data_+b.offset,b.decoded_size);}
            else{size_t n=ZSTD_decompress(cache.raw.data(),cache.raw.size(),data_+b.offset,b.encoded_size);
                require(!ZSTD_isError(n)&&n==cache.raw.size(),"NS pool decompression failed");}
            require(checksum(cache.raw.data(),cache.raw.size())==b.checksum,"NS pool block checksum");
            cache.offsets.clear();cache.lengths.clear();cache.offsets.reserve(b.count);cache.lengths.reserve(b.count);
            size_t p=0;
            for(uint32_t i=0;i<b.count;++i){uint64_t length=get_varint(cache.raw.data(),cache.raw.size(),p);
                require(length&&length<=cache.raw.size()-p,"truncated NS pool definition");
                cache.offsets.push_back(p);cache.lengths.push_back(length);p+=length;}
            require(p==cache.raw.size(),"trailing NS pool bytes");cache.number=lo;
        }
        uint32_t rank=id-b.first_id;
        const char* bytes=reinterpret_cast<const char*>(cache.raw.data()+cache.offsets[rank]);
        if(capture_)capture_->remember_existing(id,std::string_view(bytes,cache.lengths[rank]));
        return std::string(bytes,cache.lengths[rank]);
    }
    void capture_existing(NsPoolBuilder*builder)const{capture_=builder;}
    std::vector<Record> definition_v2(uint32_t id)const;
    mutable uint64_t definition_memo_hits=0,definition_memo_misses=0;
#if ZIMDB_RULE_LOADER
    mutable uint64_t rule_pool_lookups=0,rule_pool_block_misses=0,rule_pool_encoded_accessed_bytes=0,rule_pool_raw_decoded_bytes=0,rule_pool_unique_blocks=0,rule_pool_cache_hits=0;
    std::array<uint64_t,5>rule_retention_stats()const{uint64_t raw=0,payload=0;
        auto add=[&](const Cache&c){raw+=c.raw.size();payload+=c.raw.capacity()+(c.offsets.capacity()+c.lengths.capacity())*sizeof(uint32_t);};
        if(retained_enabled_){for(const auto&c:retained_)if(c)add(*c);}else for(const auto&c:cache_)add(c);
        return{retained_enabled_,rule_pool_unique_blocks,rule_pool_cache_hits,raw,payload};}
    mutable std::vector<bool>rule_pool_seen_;
#endif
    const NsPoolMeta& meta()const{return meta_;}
private:
    NsPoolBlock block(uint64_t i)const {
        require(i<meta_.blocks,"NS block rank out of range");NsPoolBlock b{};
        std::memcpy(&b,data_+meta_.directory_offset+i*sizeof(b),sizeof(b));return b;
    }
    struct Cache{uint64_t number=UINT64_MAX;Bytes raw;std::vector<uint32_t>offsets,lengths;};
    const uint8_t*data_;uint64_t committed_;NsPoolMeta meta_{};
    mutable NsPoolBuilder*capture_=nullptr;
    const NsPoolBuilder*construction_=nullptr;
    struct DefinitionMemo{uint32_t id=UINT32_MAX;size_t bytes=0;std::string encoded;std::vector<Record>rows;};
    // The existing 512 KiB byte budget, rather than a premature 64-slot ceiling,
    // bounds prototype payloads; unused slots hold no decoded definitions.
    mutable std::array<DefinitionMemo,1024>definitions_{};
    mutable size_t definition_bytes_=0,eviction_=0;
#ifndef ZIMDB_NS_POOL_CACHE_BLOCKS
#define ZIMDB_NS_POOL_CACHE_BLOCKS 16
#endif
    mutable std::array<Cache,ZIMDB_NS_POOL_CACHE_BLOCKS>cache_{};
    bool retained_enabled_=false;
    mutable std::vector<std::unique_ptr<Cache>>retained_;
};
