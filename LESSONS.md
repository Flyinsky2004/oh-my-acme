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
- Done right: 运行 `verification/whitespace/check.sh`；脚本对跟踪改动与未跟踪文件分别检查，接受无诊断的 0 或 1 差异状态，诊断时退出非零。
- Seen 3× (2026-12-11, 2026-12-11, 2026-12-11).

**对外说明状态码等具体行为前，先核对实际实现或响应，不能凭常见模式推断。**
- 2026-11-13 `/agents` 删除问题排障任务中，主会话未读到 `Web.redirect` 实现就把跳转说成 303，实际是 `http.StatusFound` 即 302；造成一次错误说明，无对应代码变更或 issue。
- 修复的 commit：无对应代码提交；同一任务核对实现后已在对话中明确更正为 302。
- Done right: 先读取 `internal/server/web.go` 的 `Web.redirect`，再结合旧代码回归输出中的 `HTMX delete returned 302` 说明原因；未知细节先标待确认。
- Seen 1× (2026-11-13).

**在 Herdr 的实际启动环境核对工具路径与版本，并执行交付命令。**
- 2026-11-13 `/agents` 修复启动后，Herdr Claude Code 目标 PATH 缺少 Node/npm，hooks 报 `node: command not found` 且前端测试未运行，路径差异原因待查。2026-12-11 基线 `c1f5bcf` 的不变量模型在 pyenv Python 3.14.5 运行通过，主会话用 Herdr 默认 Python 3.9.6 复验时 `py_compile` 通过，但运行在 `dataclass(slots=True)` 报 `TypeError`。2026-12-12 基线 `717f687` 的 Herdr 防护与证书任务首次预检只补入 `~/.local/bin`，命中桌面应用自带的 Node，执行 npm 返回 `command not found`；启动前发现。均无项目 issue。
- 修复的 commit：两次 Node 事件由主会话修正验证环境，无对应代码提交。Python 兼容性由 `09f4787` 修复，见 `verification/invariants/check.py`。
- Done right: 在实际启动环境核对 `command -v` 与版本，并执行交付命令。预检和启动使用同一登录 shell 补入 NVM，将 `~/.local/bin` 置于其前，再以绝对路径启动 CLI，避免另一份 Codex 抢占。2026-12-12 四路用该环境通过基线构建和 Go 测试二进制启动检查，前端通过 `npm ci` 与 `make web-css-check`。2026-12-11 模型修订后 Python 3.9.6 与 3.14.5 输出逐字节一致。2026-11-13 主会话补验 `npm run test-web` 24 项通过。
- Seen 3× (2026-11-13, 2026-12-11, 2026-12-12).

**Herdr 派发首条任务时，要按 CLI 的交互提示参数传入。**
- 2026-12-12 防护与证书任务基线 `717f687` 上，Herdr 把 agy 1.5.28 的首条 task 附加为位置参数；CLI 返回 `unexpected argument`，扫描防护分支仍停在登录 shell，任务未送达。无项目 issue。
- 修复的 commit：无项目提交；主会话按 `agy --help` 改用 `--prompt-interactive` 在原 Herdr 终端重新启动。
- Done right: 先核对当期 CLI 的交互式提示入口；实际读取 Herdr 校准终端与 worktree 的 `result.txt`，确认首条指令送达并可落盘，再派正式任务。
- Seen 1× (2026-12-12).

**用专属临时目录的生命周期管理基准 overlay 和编译缓存。**
- 2026-12-11 性能任务准备 Go 基线 overlay 时的 `rm -f` 清理钩子，以及不变量任务准备 Python 缓存时的 `rm -rf` 清理钩子，分别使工具拒绝启动对应命令，首轮基准与编译都未运行。无项目 issue。
- 修复的 commit：基准复跑命令随 `af32fe0` 交付。Python 编译在同轮改用临时目录包装后通过，无单独项目提交。
- Done right: 用 `tempfile.TemporaryDirectory` 托管 overlay 或 `PYTHONPYCACHEPREFIX`，只把临时路径传给对应子进程。基准复跑已编码为 `verification/performance/bench_store_state.py`；模型验收后核对交付目录中无缓存。
- Seen 2× (2026-12-11, 2026-12-11).

**审计 Go 标准库安全公告时，同时核对模块最低版本、发布工具链和实际二进制版本。**
- 2026-12-12 基线 `717f687` 的最低版本与发布流程均为 Go 1.27.3，开发机用 1.27.4。`govulncheck` 在 1.27.4 标出 5 条标准库可达符号告警，均由 Go 1.27.5 修复。无项目 issue。
- 修复的 commit：`4f27757`，模块最低版本升到 1.27.5，发布流程从 `go.mod` 读取。
- Done right: 在 Go 1.27.5 构建 Server 和 Agent，用 `go version -m` 复核两个二进制，再跑 `go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...` 确认 5 条符号告警消失。单独记录仅模块依赖且无调用的告警。
- Seen 1× (2026-12-12).

**在 zsh 下检查可选文件时，用 `rg --files -g` 匹配，避免 shell 展开不存在的路径。**
- 2026-12-12 mTLS 分支 `c392b5e` 首次列出轮换实现时，复用两个目录的 glob，`internal/agent/pki_migration*.go` 无匹配，zsh 在 `rg` 启动前退出。2026-12-14 在 IP 证书任务基线 `95449cf` 探测 Node 22 时，未匹配的 `~/.npm/_npx/*/node_modules/node/bin` 再次导致命令未执行。无项目 issue。
- 修复的 commit：无；首次使用实际提交文件名读取完整轮换代码；本次改用 rg 搜索本机缓存。
- Done right: 先运行 `git diff --name-only 717f687..HEAD` 或 `rg --files -g '*identity_rotation*.go'`，再对已确认存在的文件检查函数和上下文。探测本机可选 Node 路径时也用 `rg --files --hidden --no-ignore -g 'node'`。
- Seen 2× (2026-12-12, 2026-12-14).

**用 npm 临时安装特定平台的 Node 时，先确认对应架构的包名和版本。**
- 2026-12-14 在基线 `95449cf` 准备 IP 证书前端构建环境时，直接指定 `node-darwin-arm64@22` 得到 ETARGET，首次未安装 Node 22。无项目 issue。
- 修复的 commit：无。改用有 22.x 发布的 `node-bin-darwin-arm64`，安装在本轮临时目录。
- Done right: 先用 `npm view node-bin-darwin-arm64@22 version` 查版本，再按平台安装并验证二进制输出。本轮实测为 v22.24.0。
- Seen 1× (2026-12-14).

**集成本地分支前，SSH 无法读取公开上游时，可用 HTTPS 只读核对远端头。**
- 2026-12-12 集成任务基线 `717f687` 中，`git ls-remote origin refs/heads/main` 因本会话 SSH 公钥认证失败而没有返回远端头；具体凭据状态待查。无项目 issue。
- 修复的 commit：无；同轮对公开仓库执行 HTTPS `git ls-remote`，确认远端 main 仍为 `717f687`。
- Done right: 用原仓库的 HTTPS URL 查询同一引用，再与本地 `main` 和已知基线比较；无需为只读验证修改远端配置。
- Seen 1× (2026-12-12).

**设计代表性性能夹具前，核对真实写入路径的集合上限。**
- 2026-12-11 性能任务首轮 medium 和 large 分别用了 128 和 500 条登录记录，超过 `internal/server/web_login_history.go` 的 `adminLoginLimit`（50 条），首轮结果不能代表正常记录规模。
- 修复的 commit：`af32fe0` 将两档都改为 50 条，交付数据使用重跑结果。
- Done right: 先核对业务上限，基线和优化使用同一份修正后的夹具，只用修正后的样本计算倍率。夹具见 `internal/store/state_benchmark_test.go`。
- Seen 1× (2026-12-11).

**属性测试的生成器与辅助类型必须匹配被测函数的输入契约与签名。**
- 2026-12-11 历史属性测试的未提交初稿把 `dohAnswer` 定义为新类型，无法传入 `parseTXTAnswers` 的匿名结构切片。审阅也发现 toast 生成器的 C0 字符超出当时选定的 JSON 兼容输入域。无项目 issue。
- 修复的 commit：`648c3bb` 交付修订后的类型别名和生成域。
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

**在 zsh 下用 `$pipestatus` 或 `pipefail` 获取管道退出码，不能沿用 bash 的 `PIPESTATUS`。**
- 2026-12-12 本路 govulncheck 审计首次运行把输出接 `tee` 后用 `${PIPESTATUS[0]}` 取退出码，zsh 展开为空，只能凭输出文本判断结果。无项目 issue。
- 修复的 commit：无；同轮将输出重定向到文件后重跑并记录 `EXIT=0`。
- Done right: 用 `go run ... > log 2>&1; echo "EXIT=$?"` 避免管道；必须用管道时取 zsh 的 `$pipestatus[1]` 或先 `set -o pipefail`。
- Seen 1× (2026-12-12).

**在仓库模块目录外运行 `go run` 时，显式禁用模块模式或提供 `go.mod`。**
- 2026-12-12 证书默认算法任务的模板静态校验中，在 `/tmp` 临时目录直接执行 `go run .` 报 `go.mod file not found`，首次校验未运行，验证程序本身无问题。无项目 issue。
- 修复的 commit：无；同轮改用 `GO111MODULE=off go run main.go <templates-dir>` 后通过。
- Done right: 把临时验证程序放在仓库外，并用 `GO111MODULE=off go run main.go ...` 运行；或在该临时目录写入独立 `go.mod` 后再运行。
- Seen 1× (2026-12-12).

**Shell 变量包住命令替换时，正确结尾是 `)"`；`bash -n` 不能发现被后续引号意外闭合的赋值。**
- 2026-12-12 证书页 UI 验证的 /tmp 运行脚本把 `SETUP_CODE="$(curl ...)"` 写成 `SETUP_CODE="$(curl ...")`，外层引号由下一行代码闭合，setup/login 赋值与判断被吞进命令替换，验证首轮未进入请求阶段；无项目代码或 issue 影响。
- 修复的 commit：无（仅修正 /tmp 运行脚本，未进入仓库）。
- Done right: 赋值写成 `VAR="$(cmd)"`，结尾为 `)"`；用 DEBUG trap 查看 `BASH_COMMAND` 发现多行被合并，确认命令边界后再运行。
- Seen 1× (2026-12-12).

**本地验证使用普通虚构值或运行时随机值，避免占位文本触发工具环境的值展开。**
- 2026-12-12 证书页 UI 验证脚本使用了占位样式字符串，执行前被工具环境替换为来源未确认、可能敏感的值。已知经过本地验证流程和临时文件，未进入 Git。工具历史底层是否保留原值待查。无项目 issue。
- 修复的 commit：无；清理临时脚本和本地验证目录，验证改用运行时随机生成的测试口令。
- Done right: 工具输入和临时文件中只写普通虚构值或运行时生成值；需要占位时使用不含敏感前缀的普通文本。
- Seen 1× (2026-12-12).

**把验证通过的 PEM 块写到同一个文件前，重新编码各块以保留分隔换行。**
- 2026-12-12 P-384 Agent 迁移的未提交初稿直接把请求中的证书 PEM 拼到私钥前。证书块可以在文件末尾结束且没有换行，直接拼接会把两个 PEM 边界放在同一行，导致重启无法读取已切换的身份。由实现审阅发现，无项目 issue。
- 修复的 commit：`c392b5e`。
- Done right: 安装时从已验证的 DER 使用 `pem.EncodeToMemory` 写出规范证书块，再拼接本地私钥。`TestP384IdentityMigrationWithLegacyPKI` 刻意去掉传入证书 PEM 的末尾换行，并检查重启加载同一张证书。
- Seen 1× (2026-12-12).

**首次发布 PKI 时，要能从只发布私钥的状态继续，并保留已经发布的证书。**
- `c392b5e` 用 `O_EXCL` 分别写入 CA 和两类 Server 叶身份。2026-12-12 验收发现，写完私钥后中断，重启会被 CA 缺失检查或私钥已存在的错误阻断。无项目 issue。
- 修复的 commit：`7bf2769`。
- Done right: 从同目录发布完整 PEM，复用已发布的有效私钥，并以匹配证书的发布为完成标志。`TestPKIResumesAfterPublishingInitialKey` 重建三种只落盘私钥的状态。`TestPKIConcurrentStartupUsesOnePublishedGeneration` 和 `TestPKIRejectsMissingTrustAnchorAndMismatchedIdentity` 分别覆盖竞争与保护已有材料。本轮仅编译测试源码。
- Seen 1× (2026-12-12).

**定时任务新增的后台轮询应参与 Server 的关闭等待，并尊重调用方的取消。**
- `c392b5e` 在 Scheduler 中直接启动 Agent 身份维护 goroutine。2026-12-12 验收发现 `Server.Shutdown` 的等待组没有跟踪它，且独立的 Scheduler 上下文不能接收 Server 的关闭信号。无项目 issue。
- 修复的 commit：`7bf2769`。
- Done right: 通过 `Server.Go` 启动维护，给 Scheduler 派生上下文接入 Server 的取消。`TestIdentityMaintenanceStopsWithSchedulerOrServer` 覆盖两种取消来源。本轮仅编译测试源码。
- Seen 1× (2026-12-12).

**HTTP 处理器在超时分支退出时，应显式写出失败状态。**
- `c392b5e` 的 Agent 轮换处理器在持久化前检测到请求已取消或超时时直接返回。2026-12-12 验收发现 net/http 会在尚未写响应时默认采用 200。无项目 issue。
- 修复的 commit：`7bf2769`。
- Done right: `handleIdentityRotation` 写出 HTTP 408 后退出。`TestCanceledIdentityInstallReturnsRequestTimeout` 验证已取消的安装请求不写入文件且保留原身份。本轮仅编译测试源码。
- Seen 1× (2026-12-12).

**命中高置信度前置扫描特征的请求，阈值前也必须立即拒绝，不得透传给业务 Handler。**
- `995e77b` 的 `ScanGuard.serveHTTP` 在前置扫描命中且未达阈值、来源不可封禁或状态表满时继续调用 `next.ServeHTTP`，导致明显扫描请求仍进入 Web 与控制端业务处理。无项目 issue。
- 修复的 commit：`3c7803a`，对非显式豁免来源的高置信度前置扫描请求在阈值前、不可封禁来源及容量不足时立即返回通用 `404` 与基础安全头，达到阈值及封禁期返回 `429` 与 `Retry-After`，仅显式豁免来源与正常路径进入业务 Handler。
- Done right: 保持 `scan_exempt_cidrs` 与正常路由放行，其余命中高置信度前置扫描特征的请求在 `scanGuard.serveHTTP` 入口短路拒绝；由 `TestScanGuardWebTrustedProxyAndFallbackSafety`、`TestScanGuardNormalTrafficAndClassification` 和 `TestScanGuardBoundsSanitizedLogsAndConcurrency` 断言内部 Handler 未被调用且返回 `404` 或 `429`。
- Seen 1× (2026-12-12).

**有界扫描防护表满载未到期封禁项时，不得提前淘汰有效封禁，新源高置信探测仍须立即拒绝。**
- `995e77b` 的 `evictOneLocked` 在 `unbanned` 队列为空时会淘汰 `banned.Back()`，使大量新来源的探测洪峰可以提前驱逐仍在有效期内的封禁记录。无项目 issue。
- 修复的 commit：`3c7803a`，容量满时仅清理过期项或淘汰最旧未封禁项；若全表均为未到期封禁则拒绝写入新源（记录 `ban_skipped=capacity_full`）并保留全部有效封禁，同时对新源高置信探测仍立即返回 `404`。
- Done right: `recordSignal` 仅从 `unbanned.Back()` 回收槽位而不触碰未到期 `banned` 列表，`serveHTTP` 对未入表的高置信探测仍立即返回 `404`；由 `TestScanGuardBoundsSanitizedLogsAndConcurrency` 断言已生效封禁不被驱逐且溢出新源返回 `404`。
- Seen 1× (2026-12-12).

**IP 模式的 SAN 契约是恰好一项等于规范 IP，不能按“禁止混合”推断成必须为空。**
- `ed3ec66` 的 `validateIPIssueOptions` 要求 `len(opts.SAN)==0`，与 SPEC 第六节“SAN 正好一项相同的规范地址”相反；Server 按契约传入 SAN 时 IP 签发必然失败，2026-12-14 验收退回发现。
- 修复的 commit：`ed8895f`，改为 IPAddress、RootDomain、SAN[0] 均严格等于 `NormalizePublicIP` 的规范裸 IP，拒绝空、多项、混合与不规范写法。
- Done right: 写校验前逐字核对 SPEC 第六节共享契约；`validateIPIssueOptions` 的测试覆盖三项一致、非规范 IPv6、空/多项/重复/混合 SAN。本轮构建级，仅编译测试未执行。
- Seen 1× (2026-12-14).

**ACME 库错误只保留阶段、标准 problem 类型/状态与 ctx；只清理通过校验且已尝试下发的挑战。**
- `ed3ec66` 在目录、账号与订单失败时通过 `%w` 或 `Problem.Detail` 透出 acmez 原始文本（该版本 `acme/http.go` 会格式化 `raw='%s'` 和响应正文），且 CleanUp 无条件转发挑战对象，Present 校验失败时可能误删其他 token；2026-12-14 验收退回发现。
- 修复的 commit：`ed8895f`，新增 `safeACMEError` 仅保留阶段、标准 `urn:ietf:params:acme:error:` 类型、状态与 ctx；适配器在 Present 通过校验后记录 token→key authorization，CleanUp 仅按记录匹配执行一次，零 token 时回退到唯一未清理记录。
- Done right: 读 acmez `client.go`/`challenge.go` 确认 initiate 响应可能缺少 keyAuthorization、失败时可能返回零挑战；`TestSafeACMEErrorRedactsExternalContent`、`TestHTTP01AdapterCleanupUsesRecordedMaterial`、`TestHTTP01AdapterCleanupRequiresMatchingPresentation`、`TestIPIssueInvalidChallengeIdentifierSkipsCleanup` 与 `TestIPIssueInitiateFailureCleansUp` 覆盖。构建级，仅编译未执行。
- Seen 1× (2026-12-14).

**判断测试字面量是否发生替换时，先用 Git 对象核实原值。**
- 2026-12-14 的 IP 签发任务在 `4e49678` 误把测试样例记成未知值，导致历史条目次数多计一次。具体显示差异来源待查，未发现凭据泄露证据。另一次在 `c4bb1a5` 中对 Agent HTTP-01 注释与字符类的显示异常也直接归因于工具替换，原草稿未提交，实际原因待查。
- 修复的 commit：`5b86dcb`，本轮对照本地修订前后的测试文件，恢复原条目与原次数。Agent 分支在 `b1910b7` 更正归因。
- Done right: 逐项比较本地修订前的临时提交 `b7d652f` 与 `ed8895f` 的测试字面量。三处修改均只把虚构的 good-token 换成 adapter-token，其他内容一致。未核对前不将显示异常归因为文件被改写。
- Seen 2× (2026-12-14, 2026-12-14).

**可选功能的无效配置只能禁用该功能，不能阻止 Agent 启动或影响既有域名部署。**
- 2026-12-14 验收发现提交 `c4bb1a5` 的 `New` 对无效 `http01_webroot` 直接返回错误，Agent 无法启动，违背 SPEC 第 4 节“非法配置也要在发布前失败且不影响旧域名服务”的要求。
- 修复的 commit：`b1910b7`，`New` 记录不含路径的安全警告并仅禁用 HTTP-01，挑战请求保持固定的 409。
- Done right: `TestNewDisablesInvalidHTTP01Webroot` 覆盖相对、非规范、缺失、普通文件、符号链接、组或其他用户可写的目录，均要求启动成功且请求返回 409。复审发现 `b1910b7` 的夹具漏填 AgentID 会先命中 403，已在 `cbb854b` 补齐匹配的身份；`TestInvalidHTTP01WebrootDoesNotAffectDeploy` 验证域名部署不受影响。构建级，仅编译未执行。
- Seen 1× (2026-12-14).

**HTTP-01 清理要只读逐级校验固定目录；present 不修改已存在目录权限；部署目录要拒绝符号链接。**
- 2026-12-14 验收发现 `c4bb1a5` 的 `cleanupHTTP01Challenge` 只 Lstat 最终路径，固定两层目录若是指向同一 Webroot 其他目录的符号链接会被跟随；`ensureHTTP01Dir` 会把已存在目录改成 0755，且未拒绝他人可写目录。`b1910b7` 初次修正仅在发布时校验写权限，清理时仍缺此检查；`certificateDir` 只有词法检查，未拒绝 `cert_dir` 下的符号链接子目录。
- 修复的 commit：`b1910b7`，`cbb854b` 补查清理时的写权限。
- Done right: 清理与发布共用目录权限检查，清理只读逐级检查（缺失成功、不创建、不 chmod），见 `TestHTTP01CleanupRefusesWritableDirectory`；present 只对自建目录设置 0755，已存在目录拒绝组/其他用户可写且保持原权限；`certificateDir` 在部署前 Lstat 并拒绝符号链接或非目录。`TestHTTP01CleanupRefusesSymlinkedWellKnown`、`TestHTTP01CleanupRefusesSymlinkedChallengeSubdir`、`TestHTTP01CleanupMissingDoesNotCreateDirectories`、`TestHTTP01PresentDoesNotChangeExistingDirModes`、`TestHTTP01PresentRefusesWritableExistingDir`、`TestCertificateDirRejectsSymlinkedRoot` 与 `TestDeployRefusesSymlinkedIPDirectory` 覆盖。构建级，仅编译未执行。
- Seen 1× (2026-12-14).

**对外文档的命令与操作指引要可直接执行，并区分证书地址与控制面地址。**
- 2026-12-14 验收发现 `c4bb1a5` 的 README 自检命令在 `.well-known/acme-challenge` 未创建时 `tee` 失败；`-version <新版本>` 会被 shell 当成重定向；“修改 Agent 登记地址为公网地址”会误导用户改断 mTLS 管理地址；443 示例缺少无 SNI 时的默认主机说明，也未写 160 小时有效期与 staging/生产环境差异。
- 修复的 commit：`b1910b7`。
- Done right: 自检先 `install -d` 建两级目录并用唯一临时文件名，只删除自己创建的文件；版本示例写成 `vX.Y.Z` 并注明替换；公网地址只填证书表单，Agent 管理地址保持不变；443 示例使用 `default_server` 并说明无 SNI 选择逻辑与唯一性/冲突；补充 160 小时、staging 不受信任与生产环境注意；特性列表同步更新。
- Seen 1× (2026-12-14).

**为 Go 模板的 URL 查询串断言时，以实际渲染输出为准，不要假设 `&` 会被转义成 `&amp;`。**
- 2026-12-14 IP 证书 Server/Web 任务的离线用例把 agents.html 链接断言写成 `kind=ip&amp;agent_id=a1`；用临时渲染程序核对发现 html/template 实际输出为 `kind=ip&agent_id=a1`，若执行测试会误报。无项目 issue。
- 修复的 commit：无（交付前渲染核对后直接修正断言，未形成独立修复提交）。
- Done right: 用 `GO111MODULE=off go run` 的临时程序实际渲染 agents 模板并 grep 输出，再按真实字符串写断言；同法核对了 certipnew 的字段与属性顺序。
- Seen 1× (2026-12-14).

**IP 绑定校验在证书缺失或类型不匹配时必须拒绝，下发前复核要同时对照绑定 ID、管理地址端口、IP 与当前版本。**
- `0623cdb` 的 `validateIPDeployBinding` 对 nil/非 IP 直接返回 nil，且 `DeployCert` 最后复查传入 `latest.Certificates[certID]`；证书在复查前被删除时错误放行，2026-12-14 验收退回。
- 修复的 commit：`d3f3b49`，新增 `validateIPDeployTarget`/`validateIPDeployRequest`，缺失或类型不符一律报错，并在发放私钥前核对目标、地址端口、IP 与版本；发布版本前用 `validateIPIssueBinding` 复核原绑定与地址。
- Done right: `TestDeleteAgentDisablesIPCertificateAndBlocksBinding`、`TestCommitIssuedVersionResetsDeployStateForIP`（地址/目标/IP/删除四类拒绝）覆盖；构建级仅编译未执行。
- Seen 1× (2026-12-14).

**HTTP-01 solver 的错误与日志只用固定本地提示，绝不回显 Agent 响应正文、错误字段或底层传输文本；409 要同时提示配置与文件冲突。**
- `0623cdb` 的 `http01_agent.go` 在 `Success=false` 时把 `out.Error` 脱敏后写入日志并返回，连接错误也把底层文本写入日志；2026-12-14 验收退回。
- 修复的 commit：`d3f3b49`，全部改为固定消息，移除 `out.Error` 与传输错误回显；409 文案要求排查 `http01_webroot` 未启用或文件冲突两者。
- Done right: `TestHTTP01SolverNeverEchoesAgentBody` 断言错误与证书日志都不含响应正文/token；`TestHTTP01SolverSkipsRequestsAfterTargetDeletion` 断言删除后零请求且日志注明无法清理。构建级仅编译未执行。
- Seen 1× (2026-12-14).

**把模板内联脚本迁到外部文件时，先检索并修正所有按模板源码断言脚本内容的测试。**
- `0623cdb` 从 `certificate_new.html` 移走内联脚本后，`deploy_feedback_test.go` 的 `TestAgentPickerSubmitsEveryAgentInSelectedPanel` 仍在该模板里查找 `form.addEventListener('submit'`，测试必然失败；2026-12-14 验收退回。
- 修复的 commit：`d3f3b49`，该测试改为同时断言模板挂点（picker 容器、左右列表、`name="agents"`、方向按钮）和 `app.js` 的 submit 逻辑，并新增“模板不得含 inline script”断言。
- Done right: 迁移前用 `grep` 按模板文件名与脚本关键字检索测试；迁移后用模板 + 外部脚本两段断言保持原强度。构建级仅编译未执行。
- Seen 1× (2026-12-14).

**已签发 IP 证书的编辑表单必须把公网 IP 与目标 Agent 显示为只读/禁用并说明理由；绑定 Agent 删除后不得自动选中其他 Agent，且要禁用该证书的签发与下发入口。**
- `0623cdb` 的 IP 表单对已签发记录仍可改 IP/Agent，删除目标后下拉框会落到第一台现有 Agent，证书行也没有禁用签发/下发；2026-12-14 验收退回。
- 修复的 commit：`d3f3b49`，`ipCertificateForm` 增加 `Issued`/`MissingTarget`，模板只读 IP、禁用选择并补 hidden 字段、对已删除绑定显示专用提示；`certificateRowWithCA` 在目标缺失时禁用签发/下发并给出原因。
- Done right: `TestIPIssuedEditFormLocksAddressAndTarget`、`TestIPMissingTargetFormAndRowDisableIssueDeploy` 断言只读、hidden、删除提示与禁用入口。构建级仅编译未执行。
- Seen 1× (2026-12-14).

**发布新版本时必须清空旧的下发状态；自动下发启动失败要落成失败状态和日志，不能只写普通日志。**
- `0623cdb` 发布新版本时只重置 `Deploys` 而保留旧 `DeployStatus`（可能仍是成功），自动下发启动失败仅写 `issueLog`/`slog`；2026-12-14 验收退回。
- 修复的 commit：`d3f3b49`，提取 `commitIssuedVersion` 在 IP 发布时置 `DeployStatus=pending`，新增 `autoDeployIPAfterIssue`/`markIPAutoDeployFailed` 持久化失败状态与下发日志。复验发现该写入未检查事务错误且可能覆盖已开始的手工重试，`2505438` 补查事务结果并跳过运行中和成功状态。
- Done right: `TestCommitIssuedVersionResetsDeployStateForIP`、`TestMarkIPAutoDeployFailedPersistsStateAndLog`、`TestAutoDeployIPAfterIssueRecordsStartFailure`、`TestIPDeployStartFailureDoesNotOverwriteRetry` 覆盖；构建级仅编译未执行。
- Seen 1× (2026-12-14).

**计划只在本地合并时，先核对外部同步机制，并在每次推进 main 后复核远端引用。**
- 2026-12-14 IP 证书集成计划只合入本地 main。主会话未执行推送命令，但本机 origin/main 的 reflog 在三次快进后 7–8 秒分别记录了对 `5b86dcb`、`cbb854b`、`4063c70` 的 `update by push`，GitHub main 也已更新。仓库内未发现生效的 post-merge 钩子，推送来源待查。
- 修复的 commit：无。只读复核了远端并告知用户，未改写共享历史。
- Done right: 对比 `git reflog show main --date=iso` 与 `git reflog show refs/remotes/origin/main --date=iso` 的时间和提交，再以只读方式核对远端头。若要求保持远端不变，在确认同步来源前先在独立分支集成，避免推进被同步的 main。
- Seen 1× (2026-12-14).
