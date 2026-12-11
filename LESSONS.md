# 错误复盘

每条采用一句加粗规则和随后四行记录。独立事件才增加 Seen 次数；同一次排障的多次验证不重复计数。未知来源或修复标明待定位。

**HTMX 请求需要整页导航时，返回非 3xx 的 HX-Redirect，避免把完整页面交换进局部元素。**
- `3af22db` 已同时包含 Agent 删除按钮的 `hx-post` 与共享 helper 的普通 302；2026-11-13 用户报告在 `f9e9bf1` 基线上删除 Agent 后页面嵌套错位。根因是 XHR 跟随 302 得到完整 `/agents` 页面，HTMX 默认将其插入按钮自身。
- 修复的 commit：`187ab81`，`Web.redirect` 对 `HX-Request: true` 返回 `204 + HX-Redirect` 和空响应体，普通请求保留 302。
- Done right: `TestAgentDeleteHTMXRedirectsWholePage`、`TestAgentDeleteSequentialLeavesRemainingAndEmptyState` 和 `TestRedirectHelperHTMXAndPlain` 验证响应契约、剩余列表及空状态；将原始 `web.go` 通过 Go overlay 配上新增测试，三处回归断言先失败，修复后定向回归及 `go test -race ./...` 通过。今后修改 HTMX 操作时，同时检查响应是否为片段或整页导航。
- Seen 1× (2026-11-13).

**验收未跟踪文件的空白时，要区分 `git diff --no-index` 的差异状态与检查诊断。**
- 2026-12-11 删减、性能和不变量三个任务各自首次补查未跟踪文件时，在 `set -e` 下把与 `/dev/null` 比较的正常差异状态 1 当成失败。删减验收因而未进入计数步骤，另两路未检查后续文件。无项目 issue。
- 修复的 commit：无。三路调整命令并重跑各自验收，新增文件均无空白诊断，删减计数复算通过。
- Done right: 跟踪文件用 `git diff --check <基线>`。新增文件逐个捕获 `git diff --no-index --check /dev/null "$path"` 的输出及状态，接受无诊断的 0 或 1，并核对检查列表是否执行完。
- Seen 3× (2026-12-11, 2026-12-11, 2026-12-11).

**对外说明状态码等具体行为前，先核对实际实现或响应，不能凭常见模式推断。**
- 2026-11-13 `/agents` 删除问题排障任务中，主会话未读到 `Web.redirect` 实现就把跳转说成 303，实际是 `http.StatusFound` 即 302；造成一次错误说明，无对应代码变更或 issue。
- 修复的 commit：无对应代码提交；同一任务核对实现后已在对话中明确更正为 302。
- Done right: 先读取 `internal/server/web.go` 的 `Web.redirect`，再结合旧代码回归输出中的 `HTMX delete returned 302` 说明原因；未知细节先标待确认。
- Seen 1× (2026-11-13).

**在 Herdr 的实际启动环境核对工具路径与版本，并执行交付命令。**
- 2026-11-13 `/agents` 修复启动后，Herdr Claude Code 目标 PATH 缺少 Node/npm，hooks 报 `node: command not found` 且前端测试未运行，路径差异原因待查。2026-12-11 基线 `c1f5bcf` 的不变量模型在 pyenv Python 3.14.5 运行通过，主会话用 Herdr 默认 Python 3.9.6 复验时 `py_compile` 通过，但运行在 `dataclass(slots=True)` 报 `TypeError`。两次均无项目 issue。
- 修复的 commit：Node 事件由主会话补跑，无项目提交。Python 兼容性由不变量任务的模型提交修复，见 `verification/invariants/check.py`。
- Done right: 在实际启动环境核对 `command -v` 与版本，并执行交付命令。2026-12-11 预检用同一登录 shell 补入 NVM，将 `~/.local/bin` 置于其前并用绝对路径启动 CLI，避免 NVM 目录里的另一份 Codex 抢占。四路基线构建及 Go、Node 冒烟通过，模型修订后 Python 3.9.6 与 3.14.5 输出逐字节一致。2026-11-13 主会话补验 `npm run test-web` 24 项通过。
- Seen 2× (2026-11-13, 2026-12-11).

**用专属临时目录的生命周期管理基准 overlay 和编译缓存。**
- 2026-12-11 性能任务准备 Go 基线 overlay 时的 `rm -f` 清理钩子，以及不变量任务准备 Python 缓存时的 `rm -rf` 清理钩子，分别使工具拒绝启动对应命令，首轮基准与编译都未运行。无项目 issue。
- 修复的 commit：基准复跑命令随 `docs/performance-baseline.md` 交付。Python 编译在同轮改用临时目录包装后通过，无单独项目提交。
- Done right: 用 `tempfile.TemporaryDirectory` 托管 overlay 或 `PYTHONPYCACHEPREFIX`，只把临时路径传给对应子进程。Go 基准通过 `git show` 和 `-overlay` 复用同一夹具；模型验收后核对交付目录中无缓存。
- Seen 2× (2026-12-11, 2026-12-11).

**设计代表性性能夹具前，核对真实写入路径的集合上限。**
- 2026-12-11 性能任务首轮 medium 和 large 分别用了 128 和 500 条登录记录，超过 `internal/server/web_login_history.go` 的 `adminLoginLimit`（50 条），首轮结果不能代表正常记录规模。
- 修复的 commit：性能任务的基准提交将两档都改为 50 条，并重新测量两端。
- Done right: 先核对业务上限，基线和优化使用同一份修正后的夹具，只用修正后的样本计算倍率。夹具见 `internal/store/state_benchmark_test.go`。
- Seen 1× (2026-12-11).

**属性测试的生成器与辅助类型必须匹配被测函数的输入契约与签名。**
- 2026-12-11 历史属性测试的未提交初稿把 `dohAnswer` 定义为新类型，无法传入 `parseTXTAnswers` 的匿名结构切片。审阅也发现 toast 生成器的 C0 字符超出当时选定的 JSON 兼容输入域。无项目 issue。
- 修复的 commit：历史属性测试任务的提交修正类型别名和生成域。
- Done right: 用 `type dohAnswer = struct{...}` 匹配生产签名，直接由生成的原值计算预期。用 `legalToastText` 保持边界样本落在约定输入域，并登记落在域外的现行反例。
- Seen 1× (2026-12-11).

**JSON 中的非 BMP 字符需要合法 JSON 编码，不能用 Go 专有的 `\U` 转义。**
- `158025c` 引入的 `setToastTrigger` 用 `strconv.QuoteToASCII` 构造 HX-Trigger。2026-12-11 属性测试审阅发现 Go 1.27.4 的 `strconv/quote.go:108` 会对 emoji 生成 `\U` 转义，浏览器的 JSON 解析器不接受。
- 修复的 commit：生产修复待定位。本轮交付记录现行反例，属性生成器暂限于 JSON 兼容的 BMP 文本。
- Done right: 用 JSON 编码或合法的代理对转义，修复后恢复非 BMP 生成器和 emoji 种子。契约和当前边界见 `docs/historical-bug-properties.md` 的 HP-005。
- Seen 1× (2026-12-11).

**从损坏的主快照回退时，把备份解码到全新的状态对象。**
- 基线 `c1f5bcf` 的 `internal/store/store.go` 重用主文件的解码目标。2026-12-11 不变量模型 S7 找到类型错误可能遗留 map 项，造成恢复的内存状态与修复后的主文件分离。
- 修复的 commit：待定位。本轮交付模型和代码定位。
- Done right: 在新的 `domain.State` 中解码并校验备份再发布。用有类型错误的主快照和缺少其额外 map 项的备份验证恢复结果，模型 S7 区分类型错误和语法错误。
- Seen 1× (2026-12-11).

**异步部署结果入库时，在同一事务重新检查目标还存在。**
- 基线 `c1f5bcf` 的 `DeleteAgent` 会清除目标与部署行。2026-12-11 不变量模型 L8 找到旧队列经过 `recordDeploy` 重建行的三步反例。
- 修复的 commit：待定位。本轮交付模型和代码定位。
- Done right: 在结果事务内检查 Agent 及认领世代，定义删除项如何收尾。分别覆盖删除发生在队列取快照以前和结果提交以前的顺序。
- Seen 1× (2026-12-11).

**结束异步 worker 时，把终态提交错误纳入所有权和恢复协议。**
- 基线 `c1f5bcf` 的签发失败、部署结果及汇总入口忽略写入错误。2026-12-11 不变量模型 L9–L11 显示 worker 返回或队列排空后仍可保留运行状态。
- 修复的 commit：待定位。本轮交付模型和代码定位。
- Done right: 传播收尾及结果写入错误，定义重试和重启恢复的所有权。分别覆盖签发终态写入失败、部署汇总写入失败、结果写入失败后汇总成功。
- Seen 1× (2026-12-11).
