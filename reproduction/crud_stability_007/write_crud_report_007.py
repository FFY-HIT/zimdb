"""Human-readable report generated only from observed JSON values."""
from pathlib import Path
import json,statistics
HERE=Path(__file__).resolve().parent
OUT=HERE.parents[2]/'outputs/czds-rule-loader-006-20261203'
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def fmt(a):return f"{a['mean']:.6f} ± {a['sample_sd']:.6f}" if a['n']>1 else f"{a['mean']:.6f}（单次）"
def main():
    a=read(HERE/'ANALYSIS_007.json');ev=HERE/'evidence_current'
    assert a['native_dnsrocks_complete'] and a['pressure_complete']
    summary={(r['operation'],r['count'],r['policy']):r for r in a['summaries']};native={(r['operation'],r['count']):r for r in a['native_dnsrocks_summaries']}
    names={'insert':'新增','delete':'删除','modify':'修改'};counts=[10000,100000,500000,1000000];lines=[]
    def p(s=''):lines.append(s)
    p('# COM 在线共享 CRUD：算法设计与实测记录')
    p('\n日期：2026-12-04。当前结论：算法四臂消融和 DNSrocks 完整 COM 对照已完成；**尚未证明同时胜过三个 baseline**。BIND 和 PowerDNS 的具体失败、资源缺口见下文。')
    p('**这些速度优势限于同步写入窗口，不代表整体 CRUD 或在线服务全面胜出。** ZimDB 推迟的旧数据读取仍会在恢复、读回时发生。原生批对象的预分配也需单独做敏感性检查，不能把分配开销直接归因于算法。')
    p('\n## 1. 数学问题')
    p('给定一个不可变压缩基底、多个名字对规则的共享引用，以及逐个到达、事前未知的新增/删除/修改操作，维护与未压缩记录集合等价的可恢复状态。目标不是让每次操作都重新得到全局最小压缩文件，而是：单个名字发生少量改变时，不改写所有共享者；对任意更新前缀，限制累计展开与重组工作，同时保留正确查询。')
    p('这里新增/删除是完整规范 RR 的存在位赋值。修改是在同一个持久提交帧里删旧、加新。主实验固定 owner、type、class、TTL，仅变 RDATA；新增发生在已有名字和类型上。条件更新、任意 TTL 合并和 DNSSEC 重签不在该语义内。')
    p('术语对照：owner 就是记录所属域名；RR 是一条 DNS 记录；RRset 是同域名、同类型的一组记录；共享规则是多个域名复用的编码内容。')
    p('\n## 2. 核心算法：先合成修改，再按需整理')
    p('**第一步，不急着读旧记录。** 对同一条 RR，先添加再删除，最后只需记“它不存在”；先删除再添加，最后记“它存在”。这两个结论不需要知道原值。每个名字保存“每条 RR 最后一次赋值”的小映射。共享旧规则仍原样保留，因此一次更新不会沿共享关系传播。')
    p('**第二步，只有例外积累足够多才读取。** 给条目按 `body字节数+32` 计费。一个名字的覆盖映射超过 2048 个规范字节时，才读出该名字的旧数据，合成当前状态。这个名字在本次进程中只做一次这种热化。查询尚未热化的名字时，也必须读旧数据并叠加覆盖；工作只是推迟了，并未消失。')
    p('**第三步，整理必须由变化量支付。** 热化后保存基底和差量。只有差量重量 `D > max(128,B)` 才重建，其中 B 是当前基底重量。这样，一个很大的共享规则不可能只因一两条小变化就被反复无偿扫描。')
    p('**第四步，共享规则换物理编码也要有预算。** 每次引用增加或减少存入 64 字节工作额度。重编码前必须足额支付规定成本 `2×规范规则串长度`，否则保留仍然正确的旧编码。编码通过稳定句柄切换，其他使用者不需要改写。这里不是另造一个“高低阈值防抖”名词：实现的引用阈值是 64/64，消融只去掉额度门槛。')
    p('\n```text\n收到 put(名字, RR, 存在位)：\n  尚未热化：覆盖该 RR 的最后赋值；覆盖重量超 M 才热化\n  已热化：更新局部差量；差量超 max(128,B) 才重建\n  共享引用变化：存额度；额度足够才切换物理编码\n每 100 个逻辑操作持久提交一次；修改的删、加不可跨帧\n```')
    p('\n### 正确性和非平凡界')
    p('同一 RR 上 `put_b2 ∘ put_b1 = put_b2`，不同 RR 的赋值可交换，因而最后赋值映射就是精确正规式。热化把同一组覆盖应用到原值；局部重建只是把基底和差量合并，物理重编码可逆，三者不改变逻辑记录。')
    p('令 U 是全部赋值的计费重量，H 是真正热化过的名字，B_h 是名字 h 首次读取的原始规范支持集重量。完整算法满足：\n\n**W热化 + W局部重建 + W共享重编码 ≤ 2Σ(h∈H) B_h + 5U。**')
    p('理由是：一次热化不超过 `2B_h+2U_c,h`；一次重建因 D>B、输出支持集包含于基底与差量的并集，成本小于 `4D`，可向该周期内互不重复的更新收费；重编码不透支引用变化存入的额度。热化数量不超过 `U_c/(M+1)`，局部重建次数不超过 `U_a/129`。合并这些界得上式，且没有全部区域大小或共享扇出的乘数。完整推导在 PROOF_PACKAGE.md。')
    p('**界的限制：** W 是明确定义的规范字节账本，不是总 CPU、实际内存复制、磁盘写入或 RSS。首次原始名字很大仍须支付 B_h；没有凭空消去它。结论是单写者、单进程、有限且计数不溢出的序列界，不是每次最坏延迟、无限历史日志空间或全局最小压缩体积的保证。普通 COW、缓冲与摊还分析本身是已有思想，当前不宣称已完成新颖性查新或独立证明验收。')
    p('\n## 3. 数据、随机输入与计时协议')
    m=read(HERE/'TRACES_VERIFIED_MANIFEST.json')
    p(f"完整 COM 文本共 **441290102 条出现**，27012952680 bytes，SHA256 `{m['source_sha256']}`。基底映像 3177105132 bytes，SHA256 `d726055f2490c8e646a017d3fe1b6a0b36498cb392d1c1253160e80e3d8cc17e`。不混入 E 盘另一个快照。")
    p('随机种子 20261204001，从原始行号无放回抽取 120 万候选，筛选 NS/A/AAAA/DS/RRSIG，打乱后保留 100 万，四个规模取同一前缀。所有引擎复用逐字节相同的轨迹；不因结果不好换种子。下面是每组的真实组成，增删改均复用对应规模的记录。')
    p('\n|规模|不同名字|NS|A|AAAA|DS|RRSIG|名字索引分片|\n|---:|---:|---:|---:|---:|---:|---:|---:|')
    for n in counts:
        c=next(c for c in m['generator']['cells'] if c['count']==n);t=c['type_counts'];p(f"|{n}|{c['owners']}|{t.get('2',0)}|{t.get('1',0)}|{t.get('28',0)}|{t.get('43',0)}|{t.get('46',0)}|64/64|")
    p('1 万条前缀恰好没有稀有 AAAA，未重新抽样。64 是 ZimDB 实际独立名字索引的数量，共享规则表和日志仍共用，不代表三个 baseline 都有 64 个磁盘分片。')
    p('每格 3 次，8 核 0–7，重任务持全局实验锁串行执行。每次从同一基底启动新进程和新覆盖层。只在队列开头读取全图 SHA，不承诺每格 OS 缓存相同。主表是命令从启动到退出的墙钟，含输入解析、更新、提交和析构。恢复与独立精确比较另计。它是新覆盖层批量更新实验，不是长期积累历史或并发在线 DNS 服务的完整性能认证。')
    p('\n## 4. 正式随机消融：144 次真实更新')
    p('完整算法、关闭延迟读取、每次重建、关闭重编码预算各做 12 个工作负载×3次。均值与样本标准差如下，单位秒。')
    p('\n|操作|次数|完整算法 均值±SD|关闭延迟读取 均值±SD|无延迟/完整|完整恢复与精确核验，单次|\n|---|---:|---:|---:|---:|---:|')
    for op in names:
        for n in counts:
            x=summary[op,n,'set_budgeted'];y=summary[op,n,'set_no_deferral'];p(f"|{names[op]}|{n}|{fmt(x['wall'])}|{fmt(y['wall'])}|{y['wall']['mean']/x['wall']['mean']:.2f}×|{x['recovery_exact']['mean']:.6f}|")
    p('恢复栏是恢复重放、状态序列化和独立 oracle 比较管线总时间，不是单点查询延迟。每个操作/规模/算法臂仅首次做实际恢复，共 48 次；另外 96 次更新仍真实执行，并将持久日志与已恢复同臂参考逐字节比较。不能将它说成 144 次恢复或给复制验证填恢复时间。')
    p('\n|操作|次数|每次重建 均值±SD|关闭重编码预算 均值±SD|\n|---|---:|---:|---:|')
    for op in names:
        for n in counts:p(f"|{names[op]}|{n}|{fmt(summary[op,n,'set_eager']['wall'])}|{fmt(summary[op,n,'set_no_hysteresis']['wall'])}|")
    p('**重要负结果：** 完整算法在这些稀疏随机轨迹上的旧名字读取、热化、局部重建、共享重编码工作均为 0。收益来自无需立即读取原值的赋值合成。后两个消融臂几乎相同，有些还略快，不能包装成所有机制在自然随机 COM 上都显著加速。')
    p('\n## 5. 为检验未触发分支而补充的构造压力')
    p('这两组仍使用完整 COM 基底和原始文本独立收集的真实名字记录，但更新分布是人为构造的：大 RRset 组选每分片一个真实 NS 名字，构造 512 个 NS 目标后反复替换其中一个目标；引用阈值组每分片选两个名字，构造两个较长共享 NS 规则，让引用在 64 附近往返。前者含 10 万次压力修改，后者含 1 万次；全部准备性增删也计入计时，不剔除慢的预热。它们检验极端序列的机制，而非估计自然 COM 更新的平均收益。')
    p('\n|构造输入|算法|三轮时间 均值±SD(s)|重建工作(bytes)|重编码工作(bytes)|引用改写|\n|---|---|---:|---:|---:|---:|')
    arm_names={'set_budgeted':'完整','set_no_deferral':'关闭延迟读取','set_eager':'每次重建','set_no_hysteresis':'关闭重编码预算'}
    for r in a['pressure_summaries']:
        mm=r['metrics'];label={'large_rrset':'大RRset反复改动','threshold_return':'共享引用阈值往返'}[r['mode']];p(f"|{label}|{arm_names[r['policy']]}|{fmt(r['wall'])}|{mm['rebase_work_bytes']['mean']:.0f}|{mm['layout_work_bytes']['mean']:.0f}|{mm['consumer_reference_rewrites']['mean']:.0f}|")
    p('\n## 6. 与原生 baseline 的比较')
    p('DNSrocks 使用既有原生 DNS 编码和生产 `Batch/ExecuteBatch/Close`，只新增构造入口将上游默认关闭的 WAL 改为同步开启。不能把默认 WAL 关闭的上游模式与 ZimDB 同步提交冒充同持久性。每格原生只读点查回收所有触达名字的全部 RR，再与独立原始文本 oracle 精确比较。完整原生 COM 库由此前核验归档逐文件恢复、校验，未重新将这次恢复算成装载时间。')
    p('DNSrocks 命令总墙钟还包含原生关闭/flush/compaction 和额外全文件 fsync；其不含关闭的打开、解析、更新、提交窗口另列。ZimDB 是共享基底加持久覆盖日志原型，重启需重放，尚无持久点查索引或日志检查点。不能把下面的写入批次比较外推成完整在线查询服务全面领先。')
    p('\n|操作|次数|ZimDB命令 均值±SD(s)|DNSrocks命令 均值±SD(s)|DNSrocks内部 均值±SD(s)|命令比值 Rocks/Zim|BIND raw|PDNS LMDB|\n|---|---:|---:|---:|---:|---:|---|---|')
    wins=[]
    for op in names:
        for n in counts:
            z=summary[op,n,'set_budgeted'];r=native[op,n];wins.append(z['wall']['mean']<r['wall']['mean']);p(f"|{names[op]}|{n}|{fmt(z['wall'])}|{fmt(r['wall'])}|{fmt(r['native'])}|{r['wall']['mean']/z['wall']['mean']:.2f}×|未完成|未完成|")
    p(f"DNSrocks 已完成 36/36 次，按命令墙钟均值，ZimDB 在 {sum(wins)}/12 个格子更快。三轮是重复测量，不是跨快照、跨硬件或多随机种子的泛化证据。")
    p('**不能忽略读回成本。** 仅将写入均值与各自已有的恢复/读回核验时间作算术相加，12 格都会变成 ZimDB 数值较大。例如百万次新增约 70.871 对 50.734 秒，百万次修改约 74.010 对 52.381 秒。这不是相同服务就绪边界的端到端基准，且 ZimDB 的恢复只有一次实际执行，不能据此做正式端到端胜负推断；它明确说明当前延迟读取的成本没有被消除，需要优化并单独测量读路径。')
    p('**默认批预分配的限制。** 上游 CreateBatch 每次为新增和删除各预留十万容量，而本协议每100逻辑操作提交一次并重新建批。原表包含这条真实默认路径的分配和GC成本，不能把全部差距当作算法贡献。另列容量100的单次敏感性先导，不能悄悄替换原三轮表。')
    capacity_path=HERE/'CAPACITY_PILOT_ROWS.json'
    if capacity_path.exists():
        capacity=read(capacity_path);assert len(capacity)==3
        p('\n### 批容量敏感性先导：每项只测一次')
        p('只新增容量100的批构造入口，保留上游排序、整合、GetMulti、ExecuteBatch，仍每100逻辑操作sync WAL。没有改基底、输入或持久性。以下不是三轮均值，没有SD，也不说明全部12格的优化后比较。')
        p('\n|百万次操作|ZimDB 原三轮写入均值(s)|DNSrocks容量100 单次(s)|原默认容量三轮均值(s)|\n|---|---:|---:|---:|')
        for q in sorted(capacity,key=lambda r:list(names).index(r['operation'])):
            op=q['operation'];p(f"|{names[op]}|{summary[op,1000000,'set_budgeted']['wall']['mean']:.6f}|{q['wall_seconds']:.6f}|{native[op,1000000]['wall']['mean']:.6f}|")
        p('这组补测在本轮冻结审查之后执行，未获新的独立语义审查；已逐项核对原始计时、完整触达名字精确读回和归档。其作用是揭示适配开销，不将单次与三次混成“显著加速”结论。')
    p('**BIND 的具体阻碍：** 原生 `named` 对该 secure COM fixture 返回 REFUSED，原日志明确为 `explicit RRSIG updates are currently not supported in secure zones except at the apex`。不能删去该类型后悄悄与原五类型轨迹混比，也不能把拒绝请求所用的时间当作成功 CRUD。需要另行实现同语义原生接口（例如正确的 IXFR 或 libdns 路线）并重新验收。')
    p('**PowerDNS 的具体阻碍：** 原生 LMDB＋DNSUPDATE 的新增 fixture 通过；删除/修改虽然返回成功，但日志提示目标 RRSIG 未找到，精确读回证实旧 RRSIG 仍保留，因此这两项失败。完整 LMDB 产物还需约 45GB，现有可写盘不足，已请求扩容；保留 DNSrocks 基底后，当前建议额外至少 40GiB。既不把这两个问题算作胜出，也不以小区文件冒充完整 COM。')
    p('\n## 7. 正确性、旧结果与复现')
    p('原始文本第二次全扫描形成独立 oracle，覆盖所有触达名字的全部类型，不是由候选输出生成的参考答案。每组检查新增对象原先不存在、删除对象只出现一次；恢复时比较完整规范 RR 多重集。该精确检查并不等于每次重扫所有未触达名字。完整源映像前后 SHA 不变。构造压力 24 次均实际恢复与精确核验。')
    p('B 版本 9 个弱差异先导、C 版本 12 个先导都保留在原始表，不进入正式三轮均值。初次编译缺头文件、pkg-config 路径错误、过严的稀有类型检查、原生接口失败都保留原错误和修正记录，没有删除慢项或重抽输入。')
    tx=read(HERE/'TRANSACTION_C_RESULT.json')
    p('\n### 同输入 BASELINE / MODIFIED / ROLLBACK')
    p('在独立小区文件上使用同一条 A 记录修改输入：BASELINE 退出 1，stderr 为 `ERROR unknown command stable-crud`；MODIFIED 退出 0，将 `192.0.2.1` 改为 `192.0.2.2`，恢复后两条 RR 与独立预期一致；另一个修改副本执行 ROLLBACK.sh 后恢复原主源码 SHA，再次退出 1、得到同一错误。三者读取原小区文件的 5 条 RR 均成功且相同。回滚只恢复主源码，不宣称还原所有依赖、二进制或实验数据。')
    p(f"原主源码与回滚 SHA：`{tx['original_main_sha256']}`；修改 SHA：`{tx['modified_main_sha256']}`。修改分支是 `ZIMDB_STABLE_SET_NORMAL_FORM`，核心代码位于 `StableRuleStore::apply / materialize / layout`。")
    p('\n### 四角色路径')
    for name,rel in [('MODIFIED_FILE','candidate_source/native_zone.cpp'),('DIFF_FILE','DIFF_FILE.patch'),('VERIFICATION','VERIFICATION.txt'),('ROLLBACK','ROLLBACK.sh')]:p(f"- {name}：`{HERE.parent/rel}`")
    p('\n### 完整记录与验收口径')
    p('工作簿保留原 14 张装载/规则更新表，新增 CRUD 结果、消融、压力、原始值和协议 5 张表。原冻结审查覆盖225条观测 = 144正式消融 + 36DNSrocks + 24构造压力 + 21历史先导；另加3条容量敏感性单次先导时合计228条。原始值保留每次秒值、RSS、实际顺序、工作计数、输入/程序 SHA 和原生命令证据路径。只齐全三次的组才显示正式均值；未完成 baseline 为空而不是零。')
    p('`analyze_crud_007.py` 的 PASS 仅确认算法 144 次及对应字节/计数证据；完整 gate `verify_campaign_007.py` 对缺少 BIND/PDNS 的状态返回 exit 2。未完成项目继续保留，当前不宣称用户要求的“三个 baseline 全胜”已经达成。')
    reviews=[]
    for f in ['EXPERIMENT_AUDIT.json','CLAIMS_FROM_RESULTS.json']:
        q=HERE/f
        if q.exists():reviews.append(f+': '+str(read(q).get('verdict',read(q).get('claim_supported','see report'))))
    p('独立语义审查状态：'+('；'.join(reviews) if reviews else '尚待本轮新证据审查，不沿用旧装载实验的审查结论。'))
    rendered='\n'.join(lines)+'\n'
    for name in ['PROOF_PACKAGE.md','analyze_crud_007.py','verify_campaign_007.py']:
        label=f'[{name}]({(HERE/name).as_posix()})'
        rendered=rendered.replace('`'+name+'`',label) if '`'+name+'`' in rendered else rendered.replace(name,label)
    OUT.mkdir(parents=True,exist_ok=True);dest=OUT/'COM在线共享CRUD算法与实验.md';dest.write_text(rendered,encoding='utf-8');print(json.dumps(dict(path=str(dest),bytes=dest.stat().st_size,native_wins=sum(wins),native_total=12),ensure_ascii=False))
if __name__=='__main__':main()
