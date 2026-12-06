std::unique_ptr<FILE,int(*)(FILE*)> js_open(const fs::path&p,const char*mode){FILE*f=std::fopen(p.c_str(),mode);syscheck(f,"selection open file");return {f,&std::fclose};}
// Static rule-selection research entrypoints. Existing native v3 reader is unchanged.
uint32_t js_read32(FILE*f){uint32_t x;require(std::fread(&x,1,4,f)==4,"short selection input");return x;}
uint64_t js_read64(FILE*f){uint64_t x;require(std::fread(&x,1,8,f)==8,"short selection input");return x;}
Bytes js_readbytes(FILE*f){auto n=js_read32(f);require(n<=8*1024*1024,"selection frame bound");Bytes b(n);require(!n||std::fread(b.data(),1,n,f)==n,"short selection frame");return b;}
std::array<Bytes,5> js_streams(const Bytes&container){
 size_t p=0;require(get32(container.data(),container.size(),p)==0x334c435aU,"v3 selection input");
 for(int i=0;i<3;++i)(void)get32(container.data(),container.size(),p);
 struct D{uint32_t raw,stored,codec;uint64_t sum;};std::array<D,5>d{};
 for(auto&x:d){x.raw=get32(container.data(),container.size(),p);x.stored=get32(container.data(),container.size(),p);x.codec=get32(container.data(),container.size(),p);x.sum=get64(container.data(),container.size(),p);}
 std::array<Bytes,5>s;for(size_t i=0;i<5;++i){auto&x=d[i];require(x.raw<=kMaxPage&&x.stored<=container.size()-p,"selection stream bound");s[i].resize(x.raw);if(x.codec==0){require(x.raw==x.stored,"selection raw stream");if(x.raw)std::memcpy(s[i].data(),container.data()+p,x.raw);}else{auto n=ZSTD_decompress(s[i].data(),s[i].size(),container.data()+p,x.stored);require(!ZSTD_isError(n)&&n==s[i].size(),"selection decompress");}require(checksum(s[i].data(),s[i].size())==x.sum,"selection stream checksum");p+=x.stored;}require(p==container.size(),"selection trailing bytes");return s;
}
Bytes js_container(const std::array<Bytes,5>&s,uint32_t count,uint32_t groups,uint32_t defs,bool compress){
 require(count&&count<=kMaxPage/8&&groups&&groups<=count&&defs<=groups,"selection native counts");Bytes out;put32(out,0x334c435aU);put32(out,count);put32(out,groups);put32(out,defs);std::array<Bytes,5>stored;uint64_t total=0;
 for(size_t i=0;i<5;++i){total+=s[i].size();uint32_t codec=0;if(compress&&i!=4&&!s[i].empty()){stored[i].resize(ZSTD_compressBound(s[i].size()));auto n=independent_zstd_compress(stored[i].data(),stored[i].size(),s[i].data(),s[i].size(),3);require(!ZSTD_isError(n),"selection compress");stored[i].resize(n);if(n<s[i].size())codec=2;}if(!codec)stored[i]=s[i];put32(out,s[i].size());put32(out,stored[i].size());put32(out,codec);put64(out,checksum(s[i].data(),s[i].size()));}
 require(total<=kMaxPage,"selection decoded page bound");for(auto&b:stored)out.insert(out.end(),b.begin(),b.end());require(out.size()<=kMaxPage,"selection container bound");return out;
}
NsPoolMeta js_pool(FILE*f,const std::vector<std::string>&entries,bool compress){
 NsPoolMeta m{};std::memcpy(m.magic,"ZIMNSP1\0",8);m.entries=entries.size();std::vector<NsPoolBlock>d;Bytes raw;uint32_t first=0,count=0;
 auto flush=[&]{if(!count)return;Bytes stored=raw;uint32_t codec=0;if(compress){Bytes z(ZSTD_compressBound(raw.size()));auto n=independent_zstd_compress(z.data(),z.size(),raw.data(),raw.size(),3);require(!ZSTD_isError(n),"selection pool compression");z.resize(n);if(n<raw.size()){stored=std::move(z);codec=2;}}off_t offset=::ftello(f);syscheck(offset>=0,"selection pool offset");d.push_back({first,count,uint64_t(offset),uint32_t(stored.size()),uint32_t(raw.size()),codec,0,checksum(raw.data(),raw.size())});write_all(f,stored.data(),stored.size());m.stored_bytes+=stored.size();first+=count;count=0;raw.clear();};
 for(auto&e:entries){m.raw_bytes+=e.size();require(!e.empty()&&(e[0]=='S'||e[0]=='T'),"selection pool namespace");Bytes b;put_varint(b,e.size());b.insert(b.end(),e.begin(),e.end());if(count&&raw.size()+b.size()>65536)flush();raw.insert(raw.end(),b.begin(),b.end());++count;}flush();m.directory_offset=::ftello(f);m.blocks=d.size();m.directory_checksum=checksum(reinterpret_cast<const uint8_t*>(d.data()),d.size()*sizeof(NsPoolBlock));write_all(f,d.data(),d.size()*sizeof(NsPoolBlock));m.stored_bytes+=d.size()*sizeof(NsPoolBlock);return m;
}
int joint_export_command(const Options&o){
 Image im(o.need("image"));require(im.header().flags&kCompactKeyFlag,"joint selection requires compact source keys");uint64_t start=std::stoull(o.get("page-start","0")),count=std::stoull(o.get("page-count",std::to_string(im.header().page_count)));
 require(start<im.header().page_count&&count&&count<=im.header().page_count-start,"selection page window");
 std::cout<<"{\"flags\":"<<im.header().flags<<",\"origin_hex\":"<<json_string(hex(im.origin()))<<",\"pages\":[";
 for(uint64_t j=0;j<count;++j){if(j)std::cout<<',';auto rs=im.page(start+j);std::cout<<"{\"source_page\":"<<start+j<<",\"records\":[";
 for(size_t i=0;i<rs.size();++i){if(i)std::cout<<',';auto&r=rs[i];std::string relative=owner_from_key(r.key,std::string(1,'\0'),im.header().flags);relative.pop_back();std::cout<<"{\"key\":"<<json_string(hex(r.key))<<",\"relative\":"<<json_string(hex(relative))<<",\"type\":"<<r.type<<",\"class\":"<<r.klass<<",\"ttl\":"<<r.ttl<<",\"multiplicity\":"<<r.multiplicity<<",\"rdata\":"<<json_string(hex(r.rdata))<<'}';}
 std::cout<<"]}";}std::cout<<"]}\n";return 0;
}
int joint_pack_command(const Options&o){
 auto start=Clock::now();Image im(o.need("image"));require(im.header().flags&kCompactKeyFlag,"joint selection requires compact source keys");fs::path out=o.need("out");require(!fs::exists(out),"selection output exists");fs::create_directories(out.parent_path());auto f=js_open(out,"w+b");bool compress=o.get("codec","zstd")=="zstd";require(compress||o.get("codec")=="raw","selection codec");
 ImageHeader h=im.header();h.flags=(h.flags|kFrontFlag|kCowIndexFlag|kCompactKeyFlag|kRrsetPageFlag|kNsPoolFlag|kColumnPageFlag|kNsTemplateFlag|kNsec3PageLinkFlag)&~(kPackedIndexFlag|kPoolFlag|kNsec3NextKeyFlag);h.occurrences=h.unique_records=h.page_count=0;h.requested_codec=2;std::memset(h.reserved,0,sizeof(h.reserved));write_all(f.get(),&h,sizeof(h));CowStore store(f.get());CowSequenceBuilder builder(store);
 std::vector<std::string>entries;uint64_t pagebytes=0,rawpages=0;
 auto append=[&](const std::array<Bytes,5>&streams,uint32_t count,uint32_t owners,uint32_t defs,const std::string&key,uint64_t occurrences){
  Bytes c=js_container(streams,count,owners,defs,compress);PageIndex p{};p.offset=::ftello(f.get());p.encoded_size=p.decoded_size=c.size();p.record_count=count;p.first_key_length=key.size();require(key.size()<=kMaxKey,"selection first key");std::memcpy(p.first_key,key.data(),key.size());p.codec=0;p.checksum=checksum(c.data(),c.size());write_all(f.get(),c.data(),c.size());builder.add(p);h.occurrences+=occurrences;h.unique_records+=count;pagebytes+=c.size();rawpages+=116;for(auto&s:streams)rawpages+=s.size();
 };
 if(o.get("mode","legacy")=="legacy"){
  uint64_t first=std::stoull(o.get("page-start","0")),n=std::stoull(o.get("page-count",std::to_string(im.header().page_count)));require(first<im.header().page_count&&n&&n<=im.header().page_count-first,"selection legacy window");NsPoolBuilder pool(65536);
  for(uint64_t j=0;j<n;++j){auto records=im.page(first+j);auto c=encode_column_page_v3(records,true,h.flags,&pool);auto streams=js_streams(c);size_t pos=4;uint32_t count=get32(c.data(),c.size(),pos),owners=get32(c.data(),c.size(),pos),defs=get32(c.data(),c.size(),pos);uint64_t occurrences=0;for(auto&r:records)occurrences+=r.multiplicity;append(streams,count,owners,defs,records.front().key,occurrences);}
  pool.freeze();for(size_t id=0;id<pool.frozen_entries();++id)entries.push_back(pool.frozen_entry(id));
 }else{
  require(o.get("mode")=="planned","selection mode");auto input=js_open(o.need("plan"),"rb");char magic[8];require(std::fread(magic,1,8,input.get())==8&&std::memcmp(magic,"JSEL1\0\0\0",8)==0,"selection plan magic");uint32_t n=js_read32(input.get()),nd=js_read32(input.get());require(n&&nd<=65536,"selection counts");for(uint32_t i=0;i<nd;++i){auto b=js_readbytes(input.get());entries.emplace_back(b.begin(),b.end());}
  for(uint32_t j=0;j<n;++j){uint32_t count=js_read32(input.get()),owners=js_read32(input.get()),defs=js_read32(input.get());uint64_t occurrences=js_read64(input.get());auto key=js_readbytes(input.get());std::array<Bytes,5>streams;for(auto&s:streams)s=js_readbytes(input.get());append(streams,count,owners,defs,std::string(key.begin(),key.end()),occurrences);}
  require(std::fgetc(input.get())==EOF,"trailing selection plan");
 }
 uint64_t pool_frames=0;for(const auto&e:entries){Bytes length;put_varint(length,e.size());pool_frames+=length.size()+e.size();}NsPoolMeta pool=js_pool(f.get(),entries,compress);store.snapshot(h,builder.finish());std::memcpy(h.reserved+sizeof(CowIndexMeta),&pool,sizeof(pool));syscheck(::fseeko(f.get(),0,SEEK_SET)==0,"selection header seek");write_all(f.get(),&h,sizeof(h));syscheck(std::fflush(f.get())==0&&::fsync(::fileno(f.get()))==0,"selection sync");auto size=fs::file_size(out);
 std::cout<<"{\"status\":\"PACKED_PENDING_EXTERNAL_VALIDATION\",\"mode\":"<<json_string(o.get("mode","legacy"))<<",\"codec\":"<<json_string(o.get("codec","zstd"))<<",\"image_bytes\":"<<size<<",\"page_bytes\":"<<pagebytes<<",\"raw_page_bytes\":"<<rawpages<<",\"pool_entries\":"<<pool.entries<<",\"pool_raw_bytes\":"<<pool.raw_bytes<<",\"pool_frame_bytes\":"<<pool_frames<<",\"pool_stored_bytes\":"<<pool.stored_bytes<<",\"pool_blocks\":"<<pool.blocks<<",\"index_bytes\":"<<store.created_bytes<<",\"raw_description_bytes\":"<<rawpages+pool_frames+pool.blocks*40<<",\"unique_rrs\":"<<h.unique_records<<",\"occurrences\":"<<h.occurrences<<",\"pack_seconds\":"<<seconds_since(start)<<"}\n";return 0;
}

