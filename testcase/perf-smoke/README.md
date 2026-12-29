# 性能 / 压力冒烟门禁（perf-smoke）

## 目的

补上「性能/压力回归」这条长期缺失的检查，但**不做跨语言 benchmark，也不产出跑分排名**。

这套门禁只回答一个问题：**这一版有没有出现量级级的灾难**，例如

- 某个算法慢了 10~100 倍（实现退化、误引入 Debug 代码、锁/拷贝爆掉）；
- 明文加解密不再逐字节自校验（用「跳过校验」换速度）；
- 百万次级别的调用里内存持续上涨（泄漏），或句柄数量持续增长（句柄耗尽）。

因此阈值定得**非常宽松**：只抓「量级」级退化，不抓 10%~50% 的微基准波动。下限宽松 + 结论确定，才是能长期挂在 CI 上的门禁。

## 被测对象

两侧逻辑等价、各自独立实现，都用同一套机器可读协议输出：

| 侧 | 程序 | 使用的 API |
| --- | --- | --- |
| C | `c/crossmool/tests/perf_smoke.c` | `crossmool_*` C API |
| C++ | `cpp/crossmool/tests/perf_smoke.cpp` | `SM2Util` / `SM3Util` / `SM4Util` C++ wrapper |

每个程序跑 4 个用例，**每次加解密/摘要都校验结果**，校验不一致立刻 `return 1`（性能门禁不允许靠跳过校验换速度）：

| 用例 | 内容 | 默认轮次 |
| --- | --- | --- |
| `sm4_gcm_1k` | 1 KiB 明文 SM4-GCM「加密→解密→校验→释放」，每 64 轮换一次 IV | 20000（`PERF_OPS`） |
| `sm3_digest_4k` | 4 KiB 输入 SM3 摘要，与首轮结果逐字节比对 | 20000（`PERF_OPS`） |
| `sm2_sign_verify` | 1 组固定密钥对，SM2 签名 + 验签（循环内不重建密钥） | 200（`PERF_SIGN_OPS`） |
| `sm4_gcm_soak` | 压力/泄漏用例：256 B 明文「加密→解密→校验→释放」，每 10000 轮打印一次 RSS（缩小轮次时按 ops/10 采样，保证至少 10 个点） | 100000（`PERF_SOAK_OPS`） |

计时：C 用 `QueryPerformanceCounter`，C++ 用 `std::chrono::steady_clock`。
内存：`GetProcessMemoryInfo`（`psapi`）。句柄：`GetProcessHandleCount`。

## 怎么跑

```powershell
# 1) 构建（Release；perf_smoke 故意不进 ctest 集合，但可以直接 --target 构建）
cmd /c "call ""H:\Programs\Microsoft\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"" >nul && cmake --build c\crossmool\build131 --config Release --target perf_smoke"
cmd /c "call ""H:\Programs\Microsoft\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"" >nul && cmake --build cpp\crossmool\build131 --config Release --target perf_smoke"

# 2) 跑门禁（Node，无第三方依赖）
node testcase\perf-smoke\run-perf-smoke.mjs

# 3) 慢机器 / 被占用的 CI：等比缩小轮次再跑
$env:PERF_SCALE=0.2; node testcase\perf-smoke\run-perf-smoke.mjs
```

`perf_smoke` 两侧都**不**注册到 `enable_testing()` 的默认 ctest 集合，避免日常 `ctest` 被 10 万轮压测拖慢。

可执行文件位置（脚本按此自动定位）：

- C：`c/crossmool/build131/tests/Release/perf_smoke.exe`
- C++：`cpp/crossmool/build131/bin/Release/perf_smoke.exe`

`PERF_SCALE`（默认 1）等比缩放全部轮次（`PERF_OPS` / `PERF_SIGN_OPS` / `PERF_SOAK_OPS`）；soak 至少保留 1000 轮，保证仍有 ≥3 个 RSS 采样点。

## 二进制输出协议

```
PERF case=<名字> tag=<c|cpp> ops=<n> ms=<f> ops_per_sec=<f> rss_delta_kb=<n>
PERF-RSS case=sm4_gcm_soak ops=<n> rss_kb=<n>          # 每 10000 轮一次 + 结束一次
PERF-HANDLE case=<名字> before=<n> after=<n> delta=<n>
PERF-FAIL case=<名字> ...                              # 仅失败时，stderr
```

## 脚本汇总输出

```
[perf] C    sm4_gcm_1k       ops=20000 ms=  1045.7 ops_per_sec=   19127 rss_delta_kb=  128  PASS
[perf] C++  sm4_gcm_soak     ops=100000 ms= 16556.6 ops_per_sec=    6040 rss_delta_kb=  -60  PASS
```

字段固定为：语言、用例、`ops=`、`ms=`、`ops_per_sec=`、`rss_delta_kb=`、`PASS/FAIL`（原始二进制行里也是同一组 `key=value`，脚本只做排序与判定）。任一断言失败 → 打印问题清单并以退出码 `1` 结束。

## 断言与阈值

| 断言 | 门槛 | 为什么是这个值 |
| --- | --- | --- |
| 用例必须完成 | 进程退出码必须为 0，且 4 个用例都有 `PERF` 行、`tag`/`ops` 与请求一致 | 崩溃/跳过比"慢"更严重 |
| 吞吐下限 | 每侧每用例 `ops_per_sec >= 实测基线 / 20`，再向下取整到好读的数（见下表） | 20 倍余量足以吸收 CI 抖动、慢机器、编译选项差异和被其它任务抢占的 CPU；仍然能在「10x 变慢」甚至「100x 变慢」时报红 |
| 单用例 RSS 增量 | `rss_delta_kb <= 8192`（8 MiB） | 实测 0~360 KiB，留 ~20–50 倍余量；真泄漏会按 MB 级往上跳 |
| soak RSS 增长 | `max(rss_kb) - min(rss_kb) <= 16384`（16 MiB） | 稳定实现在 100000 轮里 RSS 是一条平线；泄漏实现会单调爬升 |
| 句柄稳定性 | 每用例 `handle delta <= 16` | 实测全部为 0；句柄泄漏（每轮 +1）在几千轮时就会撞线 |

## 基线（实测）与门禁下限

测量条件（**单次测量，仅作趋势参考**）：

- CPU：13th Gen Intel Core i7-13620H（10 核 / 16 线程，基频 2.4 GHz），内存 15.7 GB
- 操作系统：Windows 11 企业版 LTSC 24H2，10.0.26100 build 26100
- 构建：MSVC（Visual Studio 2026 工具链），**Release**（`/O2 /MD`，`CMAKE_BUILD_TYPE=Release`）
- 测量日期：2026-12-29
- 轮次：`PERF_SCALE=1`（20000 / 20000 / 200 / 100000）
- 注意：测量时该机器上并行跑着其它构建/测试任务（采样时 CPU 占用约 95%），同一份二进制重复跑吞吐波动很大。`PERF_SCALE=1` 的三次完整实测里，`C sm4_gcm_1k` 分别是 15913 / 8156 / 19127 ops/s（相差 2.3 倍），`C++ sm4_gcm_soak` 是 2911 / 2618 / 6040 ops/s。下表的基线取较快的一次，门槛只取「基线/20」——所以慢机器、抢占、Debug 混入都不会误报，只有真正的量级退化才会红。

| 侧 | 用例 | 实测 ops_per_sec | 门禁下限（基线/20，取整） | 实测 ms（整轮） | rss_delta_kb |
| --- | --- | --- | --- | --- | --- |
| C | `sm4_gcm_1k` | 15913 | **700** | 1257 | 140 |
| C | `sm3_digest_4k` | 52007 | **2000** | 385 | 0 |
| C | `sm2_sign_verify` | 313 | **10** | 640 | 60 |
| C | `sm4_gcm_soak` | 58773 | **2000** | 1701 | 28 |
| C++ | `sm4_gcm_1k` | 1087 | **50** | 18406 | 352 |
| C++ | `sm3_digest_4k` | 32657 | **1000** | 612 | 0 |
| C++ | `sm2_sign_verify` | 218 | **10** | 916 | 56 |
| C++ | `sm4_gcm_soak` | 2911 | **100** | 34349 | -56 |

基线写在 `run-perf-smoke.mjs` 的 `BASELINE_OPS_PER_SEC`，下限由 `passFloor()`（基线/20 向下取整到一位有效数字）算出，两处常量与上表一致。

**换机器怎么办**：如果是全新机器/新工具链，先在空载下跑一遍 `node testcase/perf-smoke/run-perf-smoke.mjs`，确认全部 PASS 后，把该机器上测得的 `ops_per_sec` 更新到基线表（README + 脚本），再提交。不要因为「数字变小了」直接判定回归。

## 数字怎么用

- 只用于**趋势**：同一台机器、同一份构建配置下，版本之间比较量级。
- **不作排名**：C 与 C++ 的绝对值差异来自 wrapper 的编码转换/异常开销（属于设计选择，不是性能优劣结论），跨语言比较没有意义。
- 看到 FAIL 先做三件事：确认是 Release 构建、确认机器不是被别的任务压满、看 `PERF-FAIL` 行定位是用例失败（正确性）还是断言失败（吞吐/内存/句柄）。