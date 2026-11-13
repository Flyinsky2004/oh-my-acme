# 错误复盘

每条采用一句加粗规则和随后四行记录。独立事件才增加 Seen 次数；同一次排障的多次验证不重复计数。未知来源或修复标明待定位。

**HTMX 请求需要整页导航时，返回非 3xx 的 HX-Redirect，避免把完整页面交换进局部元素。**
- `3af22db` 已同时包含 Agent 删除按钮的 `hx-post` 与共享 helper 的普通 302；2026-11-13 用户报告在 `f9e9bf1` 基线上删除 Agent 后页面嵌套错位。根因是 XHR 跟随 302 得到完整 `/agents` 页面，HTMX 默认将其插入按钮自身。
- 修复的 commit：`187ab81`，`Web.redirect` 对 `HX-Request: true` 返回 `204 + HX-Redirect` 和空响应体，普通请求保留 302。
- Done right: `TestAgentDeleteHTMXRedirectsWholePage`、`TestAgentDeleteSequentialLeavesRemainingAndEmptyState` 和 `TestRedirectHelperHTMXAndPlain` 验证响应契约、剩余列表及空状态；将原始 `web.go` 通过 Go overlay 配上新增测试，三处回归断言先失败，修复后定向回归及 `go test -race ./...` 通过。今后修改 HTMX 操作时，同时检查响应是否为片段或整页导航。
- Seen 1× (2026-11-13).

**对外说明状态码等具体行为前，先核对实际实现或响应，不能凭常见模式推断。**
- 2026-11-13 `/agents` 删除问题排障任务中，主会话未读到 `Web.redirect` 实现就把跳转说成 303，实际是 `http.StatusFound` 即 302；造成一次错误说明，无对应代码变更或 issue。
- 修复的 commit：无对应代码提交；同一任务核对实现后已在对话中明确更正为 302。
- Done right: 先读取 `internal/server/web.go` 的 `Web.redirect`，再结合旧代码回归输出中的 `HTMX delete returned 302` 说明原因；未知细节先标待确认。
- Seen 1× (2026-11-13).

**通过 Herdr 委派前，在目标启动环境核对所需工具，并如实补齐未运行的验收。**
- 2026-11-13 `/agents` 修复的 Herdr Claude Code 任务中，启动后才发现目标环境的 PATH 没有 Node/npm，导致全局 hooks 报 `node: command not found` 且 lane 未运行前端测试；主会话环境能找到工具。为何 Herdr 未带入 Node 路径仍待查，无对应项目 commit / issue。
- 修复的 commit：无；未改动 Herdr 或用户全局配置。本次由主会话在可用环境补跑前端测试，环境差异本身尚未修复。
- Done right: 委派前在与 agent 相同的启动环境执行 `command -v go node npm`，确认必要工具；缺失项写入任务约束和 result.txt，由集成人实际补验。此次主会话执行 `npm run test-web`，24 项全部通过，没有把 lane 未运行的检查算作通过。
- Seen 1× (2026-11-13).
