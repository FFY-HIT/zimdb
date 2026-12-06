# 当前 ZIMDNS1 原生核心

本目录的 20 个本地 include 依赖组成当前完整核心，包含区域构建、查询、
联合选择的 native 接口、分页优化、F6b 规则编译和预算稳定共享 CRUD。
带 v2/v3 后缀的列页文件仍被当前核心包含，不能按名称删除。

```sh
make -C experiments/queryable_zone
make -C experiments/queryable_zone check
```

需要 C++17、ldns、LZ4、Zstd、OpenSSL 和 pthreads。
使用可选固定版 SIMD parser 时传入 `SIMDZONE_DIR`；版本见 `dependencies.json`。
三个独立工具 `fingerprint_image.cpp`、`check_text_parity.cpp`、`reencode_image.cpp`
与当前核心一起收集并独立编译核验；不把工作树换行差异称作算法更新。

合成回归和支持范围见 `../../tests/native/README.md`。
实际主入口、模板语言、存在位赋值与完整区域装载不可互相替代；
历史性能数字不在此目录作为当前实现的无条件保证。
