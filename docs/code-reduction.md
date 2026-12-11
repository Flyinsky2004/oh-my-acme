# 代码体量基线与首批删减

## 1. 口径

- 基线提交：`c1f5bcfc37a72c6ce3df9b36bf3374e4bf9695dd`。任务开始时 `HEAD` 与该提交一致。
- 行数口径：每个文件用 `awk 'END {print NR}'` 统计物理行；最后一行为无换行结尾时同样计 1 行。所有分组使用同一口径。
- 主指标（手写生产源）：`go_prod` + `shell` + `templates` + `js_native` + `css_hand`。
  - `go_prod`：Git 跟踪的 `.go`，排除 `_test.go`。
  - `shell`：全部 `.sh`。
  - `templates`：`internal/server/web/templates/*.html`。
  - `js_native`：`internal/server/web/static/*.js`，排除 vendored `htmx.min.js`。
  - `css_hand`：`internal/server/web/styles/*.css`。
- 单列分组：`go_test`（Go 测试）、`js_test`（`internal/server/web/tests/*.cjs`）、`css_gen`（生成的 `internal/server/web/static/app.css`）、`vendor`（`htmx.min.js`）、`lock`（`package-lock.json`、`go.sum`）、`docs`（`*.md`）、`other`（Makefile、package.json、go.mod、.gitignore、CI、示例配置）。
- 另报 `all_text`：上述所有 Git 跟踪文本文件之和，含测试、生成物、vendored、锁文件和文档。当前无二进制跟踪文件；`htmx.min.js` 为压缩文本，按 1 个物理行计。
- 当前值统计工作区内容：`git ls-files` 加上尚未跟踪的本文件（若已提交则自动去重）。本轮改动未提交，`HEAD` 仍等于基线。

## 2. 可复跑命令

```sh
base=c1f5bcfc37a72c6ce3df9b36bf3374e4bf9695dd

classify() {
  case "$1" in
    *_test.go) echo go_test ;;
    *.go) echo go_prod ;;
    *.sh) echo shell ;;
    internal/server/web/templates/*.html) echo templates ;;
    internal/server/web/static/htmx.min.js) echo vendor ;;
    internal/server/web/static/*.js) echo js_native ;;
    internal/server/web/tests/*.cjs) echo js_test ;;
    internal/server/web/styles/*.css) echo css_hand ;;
    internal/server/web/static/app.css) echo css_gen ;;
    package-lock.json|go.sum) echo lock ;;
    *.md) echo docs ;;
    *) echo other ;;
  esac
}

count_rev() {
  git ls-tree -r --name-only "$1" | while IFS= read -r f; do
    n=$(git show "$1:$f" | awk 'END {print NR}')
    printf '%s\t%d\t%s\n' "$(classify "$f")" "$n" "$f"
  done
}

count_worktree() {
  { git ls-files
    [ -f docs/code-reduction.md ] && echo docs/code-reduction.md
    [ -f internal/server/telegram_render_equivalence_test.go ] && echo internal/server/telegram_render_equivalence_test.go
  } | sort -u | while IFS= read -r f; do
    n=$(awk 'END {print NR}' "$f")
    printf '%s\t%d\t%s\n' "$(classify "$f")" "$n" "$f"
  done
}

summarize() {
  awk -F'\t' '{n[$1]+=$2; c[$1]++} END {for (k in n) printf "%-9s %6d lines %3d files\n", k, n[k], c[k]}' | sort
}

count_rev "$base" | summarize       # 基线
count_worktree | summarize          # 当前工作区
count_worktree | awk -F'\t' '$1=="go_prod"||$1=="shell"||$1=="templates"||$1=="js_native"||$1=="css_hand"{s+=$2} END{print "production", s}'
count_worktree | awk -F'\t' '{s+=$2} END{print "all_text", s}'
```

如需按目录拆分 Go 生产代码：

```sh
count_worktree | awk -F'\t' '$1=="go_prod"{split($3,p,"/"); d=p[1]"/"p[2]; s[d]+=$2} END{for (d in s) print d, s[d]}' | sort -k2 -rn
```

## 3. 实测统计

基线：

| 分组 | 行数 | 文件数 |
| --- | ---: | ---: |
| go_prod | 11,713 | 44 |
| go_test | 10,186 | 32 |
| shell | 436 | 3 |
| templates | 859 | 12 |
| js_native | 381 | 3 |
| js_test | 601 | 3 |
| css_hand | 1,306 | 1 |
| css_gen | 2 | 1 |
| vendor | 1 | 1 |
| lock | 1,225 | 2 |
| docs | 192 | 4 |
| other | 245 | 7 |
| **all_text** | **27,147** | **113** |

基线手写生产源合计 **14,695** 行；测试合计 10,787 行；生成物 + vendored + 锁文件合计 1,228 行。

当前工作区（本文件加入前）：

| 分组 | 行数 | 文件数 |
| --- | ---: | ---: |
| go_prod | 11,701 | 44 |
| 其余分组 | 与基线相同 | 与基线相同 |
| **手写生产源** | **14,683** | — |
| **all_text** | **27,135** | — |

本批净删减：`go_prod` **-12 行**，其余生产分组 0；手写生产源由 14,695 降至 14,683，降幅 0.082%。按第 2 节脚本口径（含本文件、不含 `result.txt`），本文件 247 行；`docs` 为 439 行、`all_text` 为 27,382 行（114 个文件），均不计入生产指标。

Go 生产代码目录分布（当前）：

| 目录 | 行数 |
| --- | ---: |
| internal/server | 6,333 |
| internal/agent | 2,455 |
| internal/updater | 814 |
| internal/acme | 564 |
| internal/store | 559 |
| internal/pki | 277 |
| internal/domain | 243 |
| cmd/agent | 207 |
| cmd/server | 152 |
| internal/protocol | 97 |

## 4. 首批改动

改动文件：`internal/server/telegram_views.go`、`internal/server/telegram.go`。

删除三个纯转发包装，并在三个调用点直连原函数：

- `telegramOverviewText` → `formatTelegramOverview`
- `telegramCertificateText` → `formatTelegramCertificate`
- `telegramAgentText` → `formatTelegramAgent`

`git diff --stat`：3 insertions, 15 deletions。包装函数只执行 `return formatX(arg)`，不修改参数、不补 nil 判断、不改变排序或字符串拼接。三个调用点传入的表达式保持原样：`t.srv.st.State()`、`cert`、`agent`。

呈现契约核对：

- `formatTelegramOverview` 的 nil 证书跳过、失败项排序、中文格式不变。
- `formatTelegramCertificate` 的 nil 返回 `"未找到证书。"`、日期格式、状态标签、错误追加不变。
- `formatTelegramAgent` 的 nil 返回 `"未找到 Agent。"`、空版本/平台/时间的 `"—"` 行为不变。
- 输出仍经过 `sendRaw` 中的 `truncateTelegramText(redact(text))`，截断顺序与日志脱敏未改。
- 键盘构造、callback data、命令分支、错误文案与前置换确认均未改。
- 既有 `TestFormatTelegramOverview`、`TestFormatTelegramCertificate`、`TestFormatTelegramAgent` 直接调用三个 `formatTelegram*`，未修改。

## 5. 验证

已运行：

- `go build ./...`：通过。
- `go vet ./...`：通过。
- `git diff --check`：退出码 0。
- `gofmt -l internal/server/telegram.go internal/server/telegram_views.go`：无输出。
- `go test -run '^$' ./internal/server`：通过，仅编译测试二进制，未执行测试。
- `rg -n 'telegramOverviewText|telegramCertificateText|telegramAgentText' --glob '*.go' .`：无匹配。

未运行：现有 Go/JS 测试、Telegram 机器人实机或 API 联调。本轮验收为构建级；呈现等价性由纯转发 diff 与调用点核对支持，而非运行时回归。

## 6. 后续删减预算（估算，未计入本次净删减）

全部数字为估算，不是实测。低风险指不改变已声明的命令、文案、输出字节、协议、持久化格式和部署行为；仍需对应验证。

| 范围 | 当前行数 | 低风险估算 | 依据 | 需要补的验证 / 待定依赖 |
| --- | ---: | ---: | --- | --- |
| internal/server Go | 6,333 | 10–30 | 仅剩单次调用的呈现辅助（如 `telegramOnboardingText`，约 3 行）；`newID` 单行别名（`web.go:1244`，约 1 行）；扫描未发现无引用的非导出生产函数 | Telegram 格式测试；触及 web.go 时需 Web/HTMX 测试；`newID` 删除需确认 `store.NewID` 直接调用 |
| internal/agent Go | 2,455 | 0–10 | `createTempFile`/`createBackupFile` 等单返回包装各被两处调用，内联收益接近 0 | 见实验 C；agent 文件部署与回滚测试 |
| internal/updater | 814 | 0–10 | `FetchCatalog`、`errorsf` 均为跨包或多次调用，无死代码迹象 | updater 目录、版本比较测试 |
| internal/acme | 564 | 0–10 | 导出包装被其他包调用 | ACME helper 测试 |
| internal/store | 559 | 0–5 | 持久化路径，仅限局部重复 | store 测试与历史状态兼容 |
| internal/pki / domain / protocol | 617 | 0 | 密钥、公开数据模型、wire 契约 | 不建议 |
| cmd | 359 | 0–5 | 入口装配，仅有极薄包装 | 构建与启动检查 |
| shell（安装器） | 436 | 10–25 | `agent/install.sh:22` 与 `server/install.sh:19` 有完全相同的 `json_quote` 块 | 见实验 A；安装/升级手工验证 |
| templates | 859 | 5–20 | 列表页重复的表格收尾与登录页重复的 head 骨架 | Web UI 测试、HTMX 片段检查、人工浏览 |
| 原生 JS | 381 | 0–15 | 未发现跨文件 4 行重复块；仅小型辅助收敛 | `npm run test-web` 与浏览器手测 |
| 手写 CSS | 1,306 | 0–20 | 92 个 class 选择器中仅 5 个未在模板/JS 文本出现，且 `.registered` 等来自动态 `{{.Status}}`；`.button-row`、`.divider` 可能真无用 | 动态 class 审计、浅色/深色视觉检查 |

低风险合计约 **25–150 行**（不含本轮已删的 12 行）。中等风险、需要行为对照或属性测试才能推进的项目另估约 **200–585 行**：server 约 100–300（处理函数样板与页面数据装配）、agent 约 30–80、updater 约 10–30、acme 约 10–25、templates 约 15–50、JS 约 15–40、CSS 约 20–60。两者上限相加为 735 行，仍不足 800 行。

## 7. 距 50% 的差额与结论边界

基线手写生产源 14,695 行。达到 50% 需降至 7,347 行以内，即至少删减 **7,348 行**。首批删除 12 行后，仍差 **7,336 行**。

即使低风险预算取上限 150 行，仍差 7,186 行；再加中等风险上限 585 行，仍差 6,601 行。有边界的结论：

- 本轮识别并估算的候选（合计上限 735 行）不足以达到 50% 目标。
- 保持全部现有行为的重构可行性仍待验证。第 8 节列出三项可独立验证的实验，净行数均待测量，不能据此宣称 50% 可达成或不可达成。
- 删除或裁剪 Web、Telegram、升级、安装器等功能超出本次授权。本轮不将其作为结论或建议路径，仅在第 9 节登记为范围外候选。

## 8. 保持功能的重构实验（均未实施，净行数待测量）

以下实验只改变代码组织，不改变现有行为；每项先补兼容性证据，达到停止条件即终止。净代码计数统一使用第 1 节物理行口径，只计手写生产源；测试与生成物单列。所有净收益均待实施后测量，不得先计入预算。

### 实验 A：独立安装器共享源码，发布物保持自包含

- 实际重复代码位置：
  - `agent/install.sh:22-36` 与 `server/install.sh:19-33`：`json_quote`，15 行。
  - `agent/install.sh:38-52` 与 `server/install.sh:34-48`：`unit_quote` 与 `set_install_dir`，15 行。
  - `agent/install.sh:89-100` 与 `server/install.sh:74-86`：架构检测与 Linux 校验，12 行。
  - `agent/install.sh:153-181` 与 `server/install.sh:149-179`：systemd 单元与下载/校验尾段，19 行。
  - 用 `difflib.SequenceMatcher` 对两文件做精确匹配，长度不小于 3 的公共块合计 85 行（含注释和空行）。这是重复上限，不是可净删行数。
- 兼容证据：`build-release.sh` 将 `server/install.sh`、`agent/install.sh` 原样复制为 `dist/install-server.sh`、`dist/install-agent.sh`；`.github/workflows/release.yml` 同样复制，并把两个安装脚本纳入 `checksums.txt`。因此发布契约是“每个组件一个可独立运行的单文件脚本”。共享源码必须在构建时内联/拼接，发布物不得在运行时下载共享部分；安装命令行与产物布局保持不变。
- 停止条件：需要运行时获取共享源码；改变安装 CLI、产物布局或校验文件含义；引号、架构检测、systemd 单元或错误文案出现字节差异；共享源码加构建拼接代码等于或超过删除的重复行。
- 净代码计数口径：净行数 = 两个安装脚本删除的重复行 − 新增共享源码行 − 构建拼接/生成脚本新增行。验证用 `bash -n` 检查生成的单文件脚本，并用固定输入对照 `json_quote`/`unit_quote` 输出与生成的 systemd 单元；不进行真实部署。已测重复上限 85 行，净收益待测量。

### 实验 B：两个交互入口复用共同业务流程

- 实际重复代码位置：
  - Agent 令牌：`internal/server/web.go:831-850` 与 `internal/server/telegram.go:823-836`。两者都调用 `CreateAgentToken*` 后构造 `AgentInstallCommand*`；共同业务已在 `internal/server/control.go:217-260` 与安装命令构造器中，入口剩余的是错误呈现和命令组装胶水。
  - 证书创建：`internal/server/web.go:540-552` 与 `internal/server/telegram.go:617-649`。仅 `CreateCertificate` 一行共同；Telegram 额外执行 `StartIssue`、等待与部署，Web 直接重定向，不属于等价流程。
  - 证书下发：`internal/server/web.go:670-699` 与 `internal/server/telegram.go:457-489`。仅 `StartDeploy*` 共同；Web 将四类错误映射为 HTTP 状态并渲染行，Telegram 发送中文消息并异步等待，不属于等价流程。
- 兼容证据：`internal/server/agents_web_test.go:270-352` 固定令牌页面的输入保留、证书绑定与 sudo/非 sudo 命令；`control_test.go`、`agent_enrollment_test.go` 固定服务层令牌语义；`certificate_crud_test.go`、`deploy_feedback_test.go` 固定删除/下发行为；Telegram 控制器测试固定其消息与前置确认。抽取共同方法后，HTTP 状态、HTML 片段、Telegram 输出字节与审计日志字段必须全部保持。
- 停止条件：授权、确认、错误文案/状态码、审计日志字段、同步/异步时序或 HTMX/Telegram 标记出现任何差异；某对入口的公共部分已只剩一次服务调用（证书创建与下发目前如此）；新服务 API 与适配层行数不小于删除的胶水行数。
- 净代码计数口径：净行数 = 删除的入口胶水行 − 新增服务方法行 − 适配/调用点改动行。上列 20+14、13+33、30+33 是函数总行数，不是可删行数；可删公共核心每对约 1–6 行。净收益待测量，可能为零或负；不为负才实施。

### 实验 C：整合同类持久化逻辑

- 实际重复代码位置：
  - `internal/agent/files.go:85-119` 的 `writeFileAtomic`（35 行）与 `:121-166` 的 `copyFileAtomic`（46 行）：相同的临时文件、`Chmod`、写入/复制、`Sync`、`Close`、`Rename`、失败清理骨架，约 30 行重复。
  - `internal/agent/identity.go:367-394` 的 `createTempFile`/`createBackupFile`/`writeTempFile`（28 行，含注释）：同样的临时文件写入骨架，只是返回临时文件名供后续统一提升。
  - 服务端同类但语义不同：`internal/store/store.go:467-483` 的 `writeFileSync`（直接写路径，含 `Sync`/`Chmod`，无 rename）、`internal/server/configfile.go:23-33` 的 `SaveConfigFile`（`WriteFile` + `Rename`，无 `Sync`）、`internal/server/pki_init.go:128-130` 的 `writeFileMode`（普通 `WriteFile`）。
- 兼容证据：`internal/agent/files_test.go` 覆盖部署校验、备份、提升与回滚；`internal/agent/identity_cleanup_test.go`、`internal/agent/register_test.go` 覆盖身份文件原子写入、回滚钩子与失败路径；`internal/store/store_test.go` 覆盖状态保存/备份。文件模式、符号链接拒绝、备份保留和错误包装均有断言。
- 停止条件：文件模式、符号链接检查、`fsync` 持久性、临时文件命名/清理、备份与回滚语义、错误包装/文案或测试注入钩子发生任何变化；agent 与服务端跨二进制共享需要新 internal 包，若新增包与适配层成本超过删除行，停止；服务端三种写入的持久性语义未证明等价前，不与 agent 侧合并。
- 净代码计数口径：净行数 = 删除的重复骨架行 − 新增共享 helper 行 − 适配层行 − 新包装配行。已测重复骨架为 35 + 46 + 28 = 109 行（含注释/包装），其中共同核心约 30 行；净收益待测量，只有为正才实施。测试行不计入生产指标。

## 9. 候选分类

确定可删（本轮已完成）：

- 三个纯转发呈现包装，共 12 物理行。

确定可删、但不在本轮文件范围或需要单独验证：

- `internal/server/web.go:1244` 的 `newID` 单行别名，改为直接调用 `store.NewID`，约 1 行。
- `internal/server/telegram_views.go` 的单次调用格式器 `telegramOnboardingText` 可内联，约 3 行；会降低命名可读性，建议与下一次 Telegram 显示层批次一起评估。
- `agent/install.sh:22` 与 `server/install.sh:19` 的 `json_quote` 重复块，约 15 行；需要安装器共享文件方案，涉及部署行为，不属于显示层。

超出本轮授权的功能裁剪候选（仅登记，不评估为实现路径，未计入本批任何估算）：

- 删除或合并 Web 管理页面及其路由、模板、JS、CSS。
- 裁剪 Telegram 命令或交互流程。
- 移除 Agent 升级/版本目录能力。
- 改变安装器支持的系统服务、Nginx 或自签模式范围。

这些候选会改变用户可见功能，本轮不授权实施，也不据此推导 50% 可达结论。

## 10. 证据边界与未完成项

- 未执行现有测试与端到端 Telegram 验证；本轮只完成构建级验收。
- 预算中的行数均为估算，未计入 12 行净删减。
- 第 8 节三项重构实验均未实施，所有净行数待测量，未计入本报告任何统计或预算。
- 扫描受限于文本与调用点分析：未做运行时反射、接口实现或外部调用方验证；生产代码中未被同包引用的非导出函数扫描结果为 0，但该方法不等价于完整死代码证明。
- 仓库外客户数据与本地部署环境未使用。
