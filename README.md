# ZimDB

当前维护代码：ZIMDNS1 原生核心、共享选择原型、F6b 规则增量编译、稳定共享 CRUD，以及修复后的 BIND / PowerDNS / DNSrocks 只读后端。

## 代码入口

| 目录 | 内容 |
|---|---|
| [experiments/queryable_zone](experiments/queryable_zone) | 当前核心的完整 20 文件依赖闭包、三个验证工具与格式回归 |
| [experiments/joint_selection](experiments/joint_selection) | 联合共享选择算法原型与穷举测试 |
| [adapters/zimcurrent](adapters/zimcurrent) | 当前三宿主适配器、C ABI 桥接、导入与可配置构建工具 |
| [tests](tests) | 可移植原生回归及有限算法引理检查 |
| [reproduction](reproduction) | 最新正式实验程序、COM 轨迹生成、原生对照辅助源码及必要冻结对照 |

## 构建

Linux / WSL 需要 C++17、make、Python 3，以及 ldns、LZ4、Zstandard、OpenSSL 开发库。

```sh
python3 -m pip install -r requirements-test.txt
make
make check
```

也可用隔离构建环境：`docker build -t zimdb .`，然后 `docker run --rm zimdb`。
容器中的开发库用于源码构建和合成回归，不冒充原论文冻结的测量环境。

可选 SIMD parser 的固定版本见 `experiments/queryable_zone/dependencies.json`。
宿主适配器需要其匹配版本的第三方源码/头文件；具体参数见 `adapters/zimcurrent/README.md`。
第三方项目按固定版本另行获取，不等于省略 ZimDB 自有源文件。

正式实验的工具构建、输入与环境要求见 [复现说明](reproduction/README.md)。
历史实验程序保留原测量字节和 Linux 环境路径，不宣称全量 COM 实验可在任意机器一键重跑。

## 本轮完整性与清理

补齐了首次发布遗漏的正式实验脚本、工作负载生成器、持久化 RocksDB 对照和模块依赖。
旧 BOGIP1 builder、libbogi23、GUI、旧适配器、无调用的探索探针已从当前代码树移除。
历史版本仍可从 Git 历史恢复；不会强推或重写历史。

保留 F4、F5、F6a、F6b、CRUD C 的冻结源码，是为了复现已报告的对照和消融，不是多套在用实现。
来源、完整性检查及本轮实际验证见 [源码完整性说明](docs/SOURCE_COMPLETENESS.md)。

## 必须保留的边界

- 联合选择原型不是默认构建路径；其目标是限定候选族的描述费用，不是任意文件的全局最小体积。
- F6b 是已有 NS 压缩规则上的增量编译，不等于完整区域首次装载。
- 稳定 CRUD 为存在位赋值；NS 动态共享的摊还字节界不是所有 CPU/I/O 开销的界。
- 三宿主的历史有限语料比较保留 8 条加权随机响应差异，不是无条件全部等价。

不上传原始 CZDS/COM、数据库、性能原始大档案、服务器凭据或私有部署配置。
