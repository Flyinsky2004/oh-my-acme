# 项目协作规则

本文件适用于主会话、Herdr 中的 Claude Code / Codex、独立 worktree agent 及子代理。

## 错误复盘与 LESSONS.md

- 开始工作、继续任务或创建/委派其他 agent 前，必须先阅读仓库根目录的 [LESSONS.md](LESSONS.md)，主动检查本次工作是否会重犯已记录的问题。
- 启动任何 agent（包括 Herdr 中的 CC/Codex、worktree agent 或子代理）时，必须在首条任务中明确宣告：先读并遵守 LESSONS.md；出现新错误要复盘并写入 LESSONS.md。不能只依赖对方自动发现该文件。
- 工作中实际犯过的错误、用户指出的问题以及排障得到的可复用教训，都要及时记录到 LESSONS.md。每条写清触发场景、错误/根因、修正办法、避免重犯的检查或回归测试，附必要的代码/任务证据；未知原因明确标为待查，不能编造结论。
- 同类教训更新已有条目，不反复堆砌；不得记录密钥、凭据、私密数据，也不得为免责而删除历史教训。交付前检查本次新教训是否已落盘。
- 并行 agent 各自在自己的 worktree 的 LESSONS.md 追加本路教训，不争写主工作区；集成人保留各路新增条目并去重，不可因合并冲突丢弃。旧 worktree 没有该文件时，先读取主工作区最新版本并据此建立本地副本，再追加。
- LESSONS.md 每条固定格式：`**<一句话规则>**`，随后依次四行：`- <哪个 commit / issue 出的事，后果是什么>`、`- <修复的 commit>`、`- Done right: <做对的例子>`、`- Seen N× (YYYY-MM-DD, YYYY-MM-DD).`。次数只计独立发生事件；来源/修复未核实则明确待定位，不编造。结构由 `go test ./internal/repocheck` 强制；派工时一并宣告此格式。

派工首条任务必须包含以下要求，并补充实际工作区路径：

> 先阅读并遵守仓库根目录的 AGENTS.md 与 LESSONS.md，再开始工作。出现新错误要复盘并及时写入 LESSONS.md；同类条目更新去重，格式与结构检查以 AGENTS.md 的 LESSONS.md 一节为准。次数只计独立事件，未核实信息标明待定位。worktree 内维护本路教训，不争写主工作区；若当前 worktree 缺少该文件，先读取主工作区最新版本建立本地副本再追加。

## 通过 Herdr 管理 coding agents

- 用户要求“开 cc / Claude Code / codex / agy”等时，默认通过 Herdr 启动和管理，除非用户明确指定其他方式；此约定不代表每次任务都要自行启动额外 agent。
- 执行前阅读 `~/.config/herdr-app/AGENTS.md`，按需核对 `herdr-app commands`、`hc --help`、`hc --skill` 和当前程序配置，不凭简称猜启动命令。
- `herdr-app` 管理窗口、space、tab 和 pane；`hc` 管理 agent 终端的启动、读取、发送指令及等待。启动 Codex 遵守 Herdr 文档中的 `codex --no-daemon` 约定。
- 不修改 Herdr 自动生成的 `AGENTS.md` 或 `.d.ts` 文件。
