# 正式实验源码与工具

这里补齐当前实验程序与其源代码依赖；不包含 COM/CZDS 输入、数据库、轨迹大文件或实验结果档案。

| 目录 | 用途 |
|---|---|
| `rule_loader_006` | F6b 九组规则更新对照与 RAW120 装载程序、边界及读回检查 |
| `crud_stability_007` | 当前 C 版本 CRUD、跨分片 COM 轨迹、RocksDB 同步 WAL 对照、精确读回与统计 |
| `full_native_009/formal_010` | 最终 BIND/PowerDNS v2 正式实验及其固定队列、留存和验收 |
| `native_interface_fix_008` | 正式原生实验实际使用的接口修复和认证辅助模块 |
| `adapters`、`go_tools` | AXFR、输入投影、原生 RocksDB 表示、指纹工具及 Go 依赖 |
| `frozen_controls` | 正式消融必须的冻结源码，而非默认实现 |
| `protocols` | 对应操作语义、计时、持久性与输入范围 |

`rocks_native_parent.go` 是正式持久化对照构建器的输入，不是另一套当前 ZimDB 核心。
`full_native_009/formal_010` 是唯一的正式队列位置，不再保留同一文件的平铺副本。

## 可移植辅助工具构建

系统依赖同核心；投影工具还需 Go，RocksDB 对照需 Go 1.26.x 和 RocksDB 9.11.2。
RocksDB 控制与当前 DNSrocks 后端使用 `facebook/dns` 提交
`4398be9512711203b8d83f8d79af578f2c46eb3f` 的 `dnsrocks/` 模块。

```sh
# 新建输出目录，不修改第三方源码，也不向源码目录写入产物。
OUT="$(mktemp -d)"
python3 reproduction/build_tools.py all --out "$OUT" \
  --dnsrocks-source /absolute/path/to/pinned-facebook-dns/dnsrocks
```

得到 `com-trace`、`axfr_source`、`source_projection`、`volume_fingerprint` 和 `rocks007`。
也可单选 `trace`、`projection` 或 `rocks`。额外库目录可通过编译环境或参数显式提供。
构建命令、stdout、stderr 和退出状态会写入输出目录。

## 记录程序与环境边界

除结果收据中的私有主机地址改为 `ZIMDB_EXPERIMENT_HOST` 环境参数外，正式测量程序保留原来的字节，包括 `/mnt/zimdb-newhost/...` 等 Linux 实验布局。
它们需要受控数据、冻结二进制、宿主版本、足够输出空间、CPU/内存配置及输入身份文件。
这些程序不是任意路径下的一键演示；不要直接在未知路径上启动留存清理或完整 COM 队列。
适配当前目录的 `build_tools.py` 是独立打包入口，不能把它的新二进制冒充此前测量的冻结二进制。

本轮完成源码完整性、编译及小规模回归，不重新生成性能均值，也不许诺所有负载优于对照。
只想测试当前实现时，在仓库根执行 `make check`，不需要真实区域数据。
