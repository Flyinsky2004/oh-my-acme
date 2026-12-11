# Store.State 快照性能基线

## 测量范围

`BenchmarkStoreState` 从真实的 [`Store.State()`](../internal/store/store.go) 入口获取一次完整快照。每次操作包含一次无竞争互斥锁的获取与释放，以及锁内克隆。夹具在计时前放进内存中的 `Store`，快照写入包级变量。计时只覆盖快照入口，文件 I/O、夹具构造、请求处理和外部调用在计时之外。

Web 总览遍历证书，证书日志先取证书再按部署目标查询 Agent 名称。Telegram 脱敏读取配置和凭据，续期调度遍历证书，部署入口读取证书和 Agent。这些调用都获取完整快照，本次结果只量化这一共同操作的单次开销。 [Web](../internal/server/web.go) · [Telegram](../internal/server/telegram_runtime.go) · [调度](../internal/server/scheduler.go) · [部署](../internal/server/service.go)

## 环境与夹具

2026-12-11 在同一台 Apple M4 上顺序运行两端。Go 版本为 `go1.27.4`，`GOOS=darwin`，`GOARCH=arm64`，`GOMAXPROCS=10`，`TZ=UTC`。每端各运行三次，使用 Go 默认的基准时长。基线提交为 `c1f5bcfc37a72c6ce3df9b36bf3374e4bf9695dd`，优化端为 `codex/oma-perf` 工作区。

| 规模 | CA | DNS 凭据 | 证书 | Agent | Token | 任务 | 登录 | 已签发版本 | 部署记录 | 紧凑 JSON 字节 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 2 | 3 | 12 | 6 | 3 | 24 | 16 | 10 | 20 | 31,685 |
| medium | 4 | 12 | 120 | 36 | 30 | 240 | 50 | 105 | 420 | 323,784 |
| large | 8 | 32 | 800 | 160 | 120 | 1,600 | 50 | 700 | 4,200 | 2,435,579 |

六类 map 使用固定键和合成数据。已签发证书包含 SAN、目标列表、版本指针和部署 map。待签发证书包含空集合，未使用的 token 省略证书绑定。夹具覆盖 UTC、固定非零偏移和零时间。登录历史遵循当前写入上限 50 条。紧凑大小由计时前 `json.Marshal` 的字节数给出，可用作序列化体量估计。 [夹具](../internal/store/state_benchmark_test.go) · [登录历史上限](../internal/server/web_login_history.go)

## 三次样本的中位数

| 规模 | ns/op 基线 → 优化 | 耗时倍率 | B/op 基线 → 优化 | 字节倍率 | allocs/op 基线 → 优化 | 次数倍率 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 135,577 → 13,533 | 10.02× | 72,189 → 25,648 | 2.81× | 563 → 167 | 3.37× |
| medium | 1,467,749 → 136,471 | 10.76× | 1,162,620 → 260,969 | 4.46× | 6,158 → 1,763 | 3.49× |
| large | 14,311,259 → 1,232,523 | 11.61× | 13,339,530 → 1,825,544 | 7.31× | 46,028 → 13,413 | 3.43× |

每项指标独立取中位数，再用基线值除以优化值。B/op 衡量每次操作的分配量。大状态的基线耗时样本在 12.93–14.78 ms/op，优化端在 1.16–1.46 ms/op。单线程样本没有提供竞争下的锁等待、GC 归因或端到端延迟数据。

| 规模 | 达到基线 100× 的目标 ns/op | 当前耗时距目标倍率 |
| --- | ---: | ---: |
| small | 1,355.77 | 9.98× |
| medium | 14,677.49 | 9.30× |
| large | 143,112.59 | 8.61× |

## 复跑

在含本次基准文件的仓库根目录运行。基线命令仅通过 overlay 替换 `internal/store/store.go`，其中的 `Store.State()` 来自基线提交。两端使用同一份当前基准文件、同一份领域类型和相同的测试参数。Python 临时目录在命令退出时自动清理。

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOMAXPROCS=10 TZ=UTC python3 - <<'PY'
import json
from pathlib import Path
import subprocess
import tempfile

source = Path.cwd() / "internal/store/store.go"
with tempfile.TemporaryDirectory(prefix="oma-state-baseline-") as tmp:
    baseline = Path(tmp) / "store.go"
    overlay = Path(tmp) / "overlay.json"
    baseline.write_bytes(subprocess.check_output([
        "git", "show", "c1f5bcfc37a72c6ce3df9b36bf3374e4bf9695dd:internal/store/store.go",
    ]))
    overlay.write_text(json.dumps({"Replace": {str(source): str(baseline)}}))
    subprocess.run([
        "go", "test", f"-overlay={overlay}", "-run", "^$", "-bench", "^BenchmarkStoreState$",
        "-benchmem", "-count=3", "./internal/store",
    ], check=True)
PY
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOMAXPROCS=10 TZ=UTC go test -run '^$' -bench '^BenchmarkStoreState$' -benchmem -count=3 ./internal/store
```

### 基线原始输出

```text
goos: darwin
goarch: arm64
pkg: github.com/Flyinsky2004/oh-my-acme/internal/store
cpu: Apple M4
BenchmarkStoreState/small-10         	    8599	    137384 ns/op	     31685 fixture-JSON-B	   71940 B/op	     563 allocs/op
BenchmarkStoreState/small-10         	    8908	    133538 ns/op	     31685 fixture-JSON-B	   72189 B/op	     563 allocs/op
BenchmarkStoreState/small-10         	    8541	    135577 ns/op	     31685 fixture-JSON-B	   72203 B/op	     563 allocs/op
BenchmarkStoreState/medium-10        	     738	   1594539 ns/op	    323784 fixture-JSON-B	 1185409 B/op	    6159 allocs/op
BenchmarkStoreState/medium-10        	     831	   1446966 ns/op	    323784 fixture-JSON-B	 1162620 B/op	    6158 allocs/op
BenchmarkStoreState/medium-10        	     841	   1467749 ns/op	    323784 fixture-JSON-B	 1136950 B/op	    6156 allocs/op
BenchmarkStoreState/large-10         	     100	  14311259 ns/op	   2435579 fixture-JSON-B	13339530 B/op	   46028 allocs/op
BenchmarkStoreState/large-10         	     100	  12927230 ns/op	   2435579 fixture-JSON-B	12806030 B/op	   46025 allocs/op
BenchmarkStoreState/large-10         	      86	  14781494 ns/op	   2435579 fixture-JSON-B	16061682 B/op	   46041 allocs/op
PASS
ok  	github.com/Flyinsky2004/oh-my-acme/internal/store	11.589s
```

### 优化端原始输出

```text
goos: darwin
goarch: arm64
pkg: github.com/Flyinsky2004/oh-my-acme/internal/store
cpu: Apple M4
BenchmarkStoreState/small-10         	   77294	     13533 ns/op	     31685 fixture-JSON-B	   25648 B/op	     167 allocs/op
BenchmarkStoreState/small-10         	   88246	     13450 ns/op	     31685 fixture-JSON-B	   25648 B/op	     167 allocs/op
BenchmarkStoreState/small-10         	   86336	     15222 ns/op	     31685 fixture-JSON-B	   25648 B/op	     167 allocs/op
BenchmarkStoreState/medium-10        	    7453	    136471 ns/op	    323784 fixture-JSON-B	  260970 B/op	    1763 allocs/op
BenchmarkStoreState/medium-10        	    8625	    135510 ns/op	    323784 fixture-JSON-B	  260969 B/op	    1763 allocs/op
BenchmarkStoreState/medium-10        	    8692	    139861 ns/op	    323784 fixture-JSON-B	  260968 B/op	    1763 allocs/op
BenchmarkStoreState/large-10         	     830	   1459193 ns/op	   2435579 fixture-JSON-B	 1825545 B/op	   13413 allocs/op
BenchmarkStoreState/large-10         	     884	   1232523 ns/op	   2435579 fixture-JSON-B	 1825537 B/op	   13413 allocs/op
BenchmarkStoreState/large-10         	     882	   1162928 ns/op	   2435579 fixture-JSON-B	 1825544 B/op	   13413 allocs/op
PASS
ok  	github.com/Flyinsky2004/oh-my-acme/internal/store	10.644s
```

## 兼容性与后续测量

- 快照按类型复制六类 map、嵌套指针和 slice，保留 nil map value 与 JSON 克隆的空集合形状。旧路径会将非 nil 的空 `TokenRecord.CertificateIDs` 转成 nil，快路径也执行这个转换。写入事务继续调用原 JSON 克隆。
- 无效 UTF-8 回退整份 JSON 克隆，由原实现决定替换字符、键排序和碰撞结果。零偏移时间检查 RFC 3339 年份范围，并转 UTC 去除单调分量。其他偏移使用与 Go JSON 时间相同的 RFC 3339 文本格式化和解析，时间失败回退原路径，保留 `State()` 的原错误与 panic。领域类型的字段或 JSON 标签变动时需要同步核对快照实现。 [类型化快照](../internal/store/state_clone.go) · [兼容性测试](../internal/store/state_clone_test.go)
- 本轮只执行构建、静态检查、测试编译和仅基准命令。深拷贝、旧 JSON、异常时间和无效 UTF-8 的断言已随测试编译。回归用例执行、写入磁盘耗时、并发竞争和实际服务负载仍待测量。
- 下一轮可单独测量 Web 的 `certificateLogData`。用临时目录放合成日志，分别在 1、8、32 个部署目标下记录整个 handler 的中位 ns/op、B/op、allocs/op 与 `State()` 次数。当前典型路径获取 `1 + N` 份快照，同一次请求复用首份快照后可测量调用次数降至 1 的收益。不同请求类型的快照次数和锁等待可另用并行基准测量。 [证书日志入口](../internal/server/web.go)
