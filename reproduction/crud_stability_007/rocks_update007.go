// Appended to the existing qualified native DNSrocks adapter (not a generic KV test).
func runUpdate007(config configuration) {
    started := time.Now()
    updater, err := rdb.NewDurableUpdater007(config.database); require(err)
    codec := newCodec()
    input, err := os.Open(config.delta); require(err)
    scan := bufio.NewScanner(input); scan.Buffer(make([]byte, 65536), 2<<20)
    batch := updater.CreateBatch()
    var updates, commits, logical uint64
    commit := func() {
        if batch.IsEmpty() { return }
        require(updater.ExecuteBatch(batch)); commits++
        batch = updater.CreateBatch()
    }
    for scan.Scan() {
        line := scan.Text()
        if line=="" || line[0]=='#' { continue }
        if line[0]=='C' { commit();fields:=strings.Split(line,"\t");if len(fields)==2{logical,err=strconv.ParseUint(fields[1],10,64);require(err)};continue }
        if len(line)<3 || line[1]!='\t' || (line[0]!='+' && line[0]!='-') { panic("invalid update trace") }
        wire,err:=hex.DecodeString(line[2:]);require(err);validateCanonical(wire)
        record:=nativeRecord(codec,wire)
        if line[0]=='+' { batch.Add(record.Key,record.Value) } else { batch.Del(record.Key,record.Value) }
        updates++
    }
    require(scan.Err());require(input.Close());commit()
    updateSeconds:=time.Since(started).Seconds()
    closed:=time.Now();require(updater.Close());syncDatabase(config.database)
    summary(config,map[string]any{"status":"DURABLE_PENDING_EXTERNAL_VALIDATION","updates":updates,"logical_operations":logical,"durable_commits":commits,"open_parse_update_commit_seconds":updateSeconds,"close_extra_sync_seconds":time.Since(closed).Seconds(),"seconds":time.Since(started).Seconds(),"sync_on_write":true,"disable_wal":false,"native_batch_implementation_unchanged":true,"modified_constructor_only":"NewDurableUpdater007","scope":"common full-RR input through native codec, production RDB Batch/ExecuteBatch, synchronous WAL, native close/compaction and all-file sync"})
}

func compactOwnerKey007(wire []byte) string {
    labels:=[][]byte{};pos:=0
    for { if pos>=len(wire){panic("short owner")};n:=int(wire[pos]);pos++;if n==0{break};if n>63||pos+n>len(wire){panic("bad owner")};labels=append(labels,wire[pos:pos+n]);pos+=n }
    if len(labels)==0||string(labels[len(labels)-1])!="com" { panic("point verifier requires com") }
    labels=labels[:len(labels)-1];var key []byte
    for i:=len(labels)-1;i>=0;i--{for _,c:=range labels[i]{if c<254{key=append(key,c+1)}else{key=append(key,255,c-253)}};key=append(key,0)}
    return string(key)
}

func runTouched007(config configuration) {
    options:=rdb.DefaultOptions()
    database,err:=rocksdb.OpenDatabase(config.database,true,false,options);require(err)
    defer database.CloseDatabase()
    ro:=rocksdb.NewDefaultReadOptions();defer ro.FreeReadOptions()
    input,err:=os.Open(config.delta);require(err);defer input.Close()
    scan:=bufio.NewScanner(input);scan.Buffer(make([]byte,65536),2<<20)
    keys:=map[string][]byte{};codec:=newCodec()
    for scan.Scan(){line:=scan.Text();if len(line)<3||line[0]=='#'||line[0]=='C'{continue};wire,err:=hex.DecodeString(line[2:]);require(err);key:=compactOwnerKey007(wire);if _,ok:=keys[key];!ok{keys[key]=nativeRecord(codec,wire).Key}}
    require(scan.Err());ordered:=make([]string,0,len(keys));for k:=range keys{ordered=append(ordered,k)};sort.Strings(ordered)
    out:=bufio.NewWriterSize(os.Stdout,1<<20)
    for _,key:=range ordered{
        _,err=fmt.Fprintf(out,"OWNER\t%s\n",hex.EncodeToString([]byte(key)));require(err)
        values,err:=database.Get(ro,keys[key]);require(err)
        for len(values)>0{v,remaining,err:=rdb.ReadNextChunk(values);require(err);wire:=nativeWire(dnsdata.MapRecord{Key:keys[key],Value:v});if compactOwnerKey007(wire)!=key{panic("native point owner mismatch")};_,err=fmt.Fprintf(out,"RR\t1\t%s\n",hex.EncodeToString(wire));require(err);values=remaining}
    }
    require(out.Flush())
}
