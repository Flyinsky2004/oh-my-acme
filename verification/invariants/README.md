# 隐式不变量的可执行模型

实现基线为 `c1f5bcfc37a72c6ce3df9b36bf3374e4bf9695dd`。代码定位、模型之外的边界和后续修复接口见[不变量台账](../../docs/implicit-invariants.md)。模型只使用合成值和 Python 3.9+ 标准库。Herdr 的 `/usr/bin/python3` 3.9.6 与已校准的 Python 3.14.5 均通过运行核验，完整输出逐字节一致。

```sh
python3 verification/invariants/check.py
python3 verification/invariants/check.py --model store
python3 verification/invariants/check.py --model lifecycle
```

- 退出 `0` 表示有限图闭合，预期通过的判据均通过，且各预期反例的最短步数吻合。
- 退出 `1` 表示图闭合检查或预期结果不符，或 Python 运行失败。参数错误退出 `2`。
- `BASELINE` 中的 `baseline` 反例是有代码锚点的实现差异。`stronger than contract` 表示断言超出了现有契约。`NEGATIVE CONTROL` 运行带一个故意改动的转换关系，只有标为 `negative control` 的新反例属于验证器自测。

状态和事件均不可变。按程序给定的初态、事件及参数顺序做多源 BFS。尚无反例的判据会检查每条边，包括终点已访问的边。输出所有事件类型、不同状态数和最大最短距离。`edges` 计有标签的生成边，含自环及有不同请求参数的同终点边。每个判据只显示第一个违例，长度以模型事件为单位。`R = Init ∪ Next(R)` 比较访问集与由所有初态、所有出边终点构成的集合，前驱关系保证每个访问状态可由某个初态到达。两种运行共享同一组初态，输出双方可达集交集及差集。固定点只属于这里定义的转换关系。

| 模型 | 基线 R | 负对照 R | 交集 | 仅基线 | 仅负对照 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Store v1.0 | 5,089 | 13,735 | 5,089 | 0 | 8,646 |
| 生命周期 v1.0 | 4,420 | 14,002 | 4,420 | 0 | 9,582 |

## Store v1.0

**S 与 Init。** `live`、`primary`、`backup`、`staged`、`prior_backup`、`reader` 取缺失值或 `(revision, extra)`。`revision ∈ {0,1,2}` 循环代表良态业务字段值，`extra` 记录一个固定的合成 map 项。`phase ∈ {idle,temp,backup,renamed,offline}`，`damage ∈ {无,语法错误,类型错误}`。`reader_linked` 在基线恒假。初态为新目录 `(live=0, primary=∅, backup=∅)`，或已有两次不同持久化快照的目录 `(1,1,0)`。其他槽初态为空，阶段为 `idle`。

**Next 与抽象映射。** `live` 投影到 `s.state`，两个磁盘槽投影到 `state.json` 与 `.backup` 的固定字段。进入事务后，同一 `Store` 的其他事务和 `State()` 读者无法在其持锁区插入。后续由下表定义，未列出的槽保持原值。

| 模型步骤 | 实现锚点及刻意合并的动作 |
| --- | --- |
| `take-snapshot`、`edit-snapshot` | [State、cloneState、preserveStateShape](../../internal/store/store.go#L116)。锁、JSON 往返、形状修正和返回合为取快照一步。随后对调用者副本的修改单独一步。 |
| `abort-callback`、`volatile-update` | [WithState](../../internal/store/store.go#L202)。准备候选和回调计算合并到一次返回，失败丢弃候选，`commit=false` 的成功路径发布内存。 |
| `stage-update`、`stage-save`、`abort-before-backup`、`backup-ready` | [Save 与 WithState](../../internal/store/store.go#L189)、[saveStateLocked](../../internal/store/store.go#L228)。`stage-*` 进入持锁区并选择候选。`backup-ready` 将序列化、同步临时文件、读旧主文件和可选的备份替换合为一步。此前的错误合并为 `abort-before-backup`。 |
| `abort-primary`、`rename-primary`、`publish` | [主文件替换](../../internal/store/store.go#L265)和[内存发布](../../internal/store/store.go#L212)。保留磁盘改名与内存提交之间可发生进程中断的窗口。`Save` 的 `publish` 只结束事务，内存候选本来就是当前值。 |
| `stop-process`、`damage-{syntax,type}` | 进程中断丢掉内存、调用者快照和模型中的临时槽，内核继续运行。损坏是离线环境事件，用来区分两类解码失败。 |
| `reopen-defaults`、`reopen-primary`、`reopen-backup` | [load](../../internal/store/store.go#L74)。重开分别对应缺主文件、正常主文件和语法或类型错误后使用有效备份。备份解码、版本校验、修复磁盘与安装内存值合成一步。没有可用备份的损坏主文件在模型中到达无法打开的终态。 |

**Inv 与归纳论证。** `S1–S6`、`S9–S10` 是基线通过的边约束。可将边约束写成状态约束 `Inv(prev,event,next)`，用三个辅助槽保留最后一条边。在初态 `event=init`，下述前件均不成立。每步替换辅助槽，只有表列事件能触发相应前件。

| 判据 | 对会触发前件的每类转换的保持性 |
| --- | --- |
| S1 | `edit-snapshot` 只改 `reader`。`take-snapshot` 建立独立副本。`publish`、`volatile-update` 不会把后续副本修改转发给 Store。 |
| S2 | `abort-callback` 是无变化边。`abort-before-backup` 和 `abort-primary` 仅清候选槽、结束事务，阶段内也没有并发写者修改 `live` 或 `primary`。 |
| S3、S9 | `rename-primary` 把同一个 `staged` 写到 `primary` 而不动 `live`。从 `renamed` 到 `publish` 之间没有其他写者，`publish` 将同一候选装入 `live`。`stop-process` 离开本次事务，随后重开采用另一条路径。 |
| S4 | `volatile-update` 只改 `live`，没有文件操作。 |
| S5、S6 | `reopen-primary` 以无损坏主文件为源。`reopen-backup` 以备份为主文件修复的源，内存是否精确等于它另由 S7 判定。 |
| S10 | `stop-process` 清除进程槽，保留当时内核可见的两个文件值。 |

**反例。** `S7` 是备份回退的实现差异。已有两份快照时，`stop-process → damage-type → reopen-backup` 保留一个只在损坏主文件出现的 map 项，主文件修复为备份而活动状态带额外项。前提是主文件发生解码类型错误且错误前后仍能写入那个 map 项，备份对应 map 为非 `null` 且缺该键。

`S8` 比实现契约强。从主备不同的初态出发，`stage-update → backup-ready → abort-primary` 后 `live` 和主文件仍为旧主值，新备份已经等于旧主值。模型自测只令快照共享引用，`take-snapshot → edit-snapshot` 两步让 `S1` 失败。

**有限界与待建模拟关系。** 假设单实例、一个持锁事务、一个调用者快照、不保留会在事务结束后修改活动图的回调引用，且主备文件是常规文件。事务失败覆盖写入或改名失败对状态的投影，省略临时文件残留、关文件错误、空文件和不支持的版本。`stop-process` 保留可见文件名，未模拟断电导致的名字或数据持久化差异。文件同步和目录同步需要不同的崩溃语义。`TransformSnapshots`、多文件 PEM、形状恢复的逐字段证据见台账。

## 证书签发与部署生命周期 v1.0

**S 与 Init。** 一个配置完整的证书，`current ∈ {∅, v1, v2}`，两个合成 Agent `A,B`。`registered` 和 `targets` 为这两个 ID 的有序子集，初值均为 `(A,B)`。`issue ∈ {pending,running,success,failed}`，活动 `task ∈ {无,issue,renew}`，`issue_worker` 表示本进程仍负责收尾。`deploy ∈ {idle,running,success,failed}`，每个 `row` 为缺失或 `(状态,版本)`，`selected` 是本轮捕获顺序，`todo` 是未完成尝试的后缀，`attempt_version` 是已读的版本或空。初态为一个尚未签发的配置，或一个已有 `v1`、无部署行的配置。两者均无活动认领或队列。

**Next 与抽象映射。** `current`、两种状态、目标和行分别投影到持久化 `Certificate` 字段，`task` 投影到该证书的活动签发/续期任务。活动和历史任务分开，终态历史在模型中遗忘。`selected`、`todo` 和 `attempt_version` 是 goroutine 局部信息。

| 模型步骤 | 实现锚点及刻意合并的动作 |
| --- | --- |
| `claim-{issue,renew}`、`duplicate-issue`、`reject-issue-during-deploy`、`claim-issue-unpersisted` | [StartIssue、claimIssue](../../internal/server/service.go#L155)。已提交的认领与启动其 worker 合成一步。重复请求保留原任务，失败提交投影成无变化。续期代表一个已经通过[扫描条件](../../internal/server/scheduler.go#L33)的调用。 |
| `publish-issue` | [runIssue](../../internal/server/service.go#L246)。模拟局部结果成功，将已写文件、版本提交和任务成功折叠成一步。旧文件删除和续期后自动调度独立于该提交。 |
| `finish-issue-failed`、`finish-issue-unpersisted` | [finishIssueFailure](../../internal/server/service.go#L305)。签发失败、日志初始化失败、发布失败统一走终止分支。持久化失败时 worker 返回，活动状态保留。 |
| `claim-all`、`claim-selected`、`duplicate-deploy`、`reject-*`、`claim-deploy-unpersisted` | [StartDeploy、StartDeployToAgents、startDeploy](../../internal/server/service.go#L381)。事务内检查并设置本轮行，提交与建立 worker 队列合为一步。选中列表涵盖空、单选、重复 `A`、两种双选顺序，以及删除后失效的选择。 |
| `read-attempt`、`record-{success,failed,missing-agent,unpersisted}` | [DeployCert](../../internal/server/service.go#L470)、[deployAgents](../../internal/server/service.go#L525)、[recordDeploy](../../internal/server/service.go#L614)。读快照和记结果分开，允许中间删除 Agent。结果是合成返回，写一行与队首出队合并。缺失 Agent 分支把本地失败和写行合为一步。写入失败时循环仍继续。 |
| `finish-deploy`、`finish-deploy-unpersisted` | [finishDeploy](../../internal/server/service.go#L545)及[完成判据](../../internal/server/web.go#L716)。队列出清后，单独提交汇总并释放局部所有权。`failed` 汇总可与仍标为 `running` 的行共存。 |
| `delete-agent`、`restart` | [DeleteAgent](../../internal/server/control.go#L262)一次提交删除注册、目标和行，保留已捕获队列。`restart` 将结束旧进程、重新加载和[启动清理提交成功](../../internal/server/server.go#L257)合并。 |

**Inv 与归纳论证。** `L1` 为状态不变量，两初态均无 `running`。只有认领步骤能写入相应的 `running`，每侧都检查另一侧未运行。成功和失败终止步骤只清自己的认领，提交失败保留原持久化状态。队列推进、拒绝、重复和删除步骤不设置认领，重启清理只将运行态转为失败。故所有基线转换保持 L1。

`L2–L7` 的前置事件在 `Init` 均为空，可以同 Store 一样提升成状态约束。重复或拒绝路径保留已有状态，符合 `L2`。`L3` 由事务内成员检查和按首次出现顺序写入队列保持。`L4` 只在队首结果事件触发，`todo` 移除一项并且其余行与选择保持。`L5` 在队列耗尽后以捕获的集合和当前版本求汇总，检查器用合格 Agent 的集合包含关系独立计算预期值。`L6` 的发布同时替换版本、清掉活动任务及历史部署行，保留上一次部署汇总。`L7` 只比较重启前后，成功恢复将所有活动认领终止，将原来汇总运行中的运行行置为失败。其他步骤不会触发各自的边约束，运行状态仍会通过 `L1` 检查。

| 判据 | 最短模型轨迹及前提 |
| --- | --- |
| L8，基线差异 | 已有 `v1`。`claim-all(A,B) → delete-agent(A) → record-missing-agent(A)`。两个写事务均成功，工作队列保留 `A`，读取时已无 Agent。整条轨迹不需要外部调用。 |
| L9，基线差异 | 尚未签发。`claim-issue → finish-issue-unpersisted`。认领写入成功，任一签发错误进入失败收尾，而收尾写未提交。活动任务继续挡住认领。 |
| L10，基线差异 | 已有 `v1`。`claim-selected(A) → read-attempt(A) → record-success(A) → finish-deploy-unpersisted`。尝试结果为合成成功，汇总事务失败，worker 返回。 |
| L11，基线差异 | 已有 `v1`。`claim-selected(A) → read-attempt(A) → record-unpersisted(A) → finish-deploy`。结果事务失败，汇总事务成功。后者只更新汇总，已无工作项但行仍显示运行。 |
| L12，超契约 | 已有 `v1`。`claim-selected(A) → read-attempt(A) → record-success(A) → finish-deploy`。汇总成功只描述这次捕获的 `A`，配置的 `B` 尚无当前版结果。 |
| L1，验证器自测 | 已有 `v1`。`claim-all(A,B) → claim-issue`。只有移除签发侧部署占用检查的负对照允许两者同时运行。 |

**有限界与待建模拟关系。** 最多两 Agent、两次新版本编号、每类一个本地 worker 槽，正常签发失败后可重试。证明域只包括单 Server 和这里列出的入口，从满足前提的已配置状态开始。旧库中的 `pending` 任务、非标准状态、证书/Agent 新建、普通配置编辑、Agent 重注册、全量部署的重复或失效配置、直接调用 `DeployAll/DeployCert`、启动回滚、关停中的外部操作、定时与 goroutine 公平性尚未映射。`claim-all` 可表示续期发布后发起的一次全量认领，模型没有“续期成功必将部署”的进度假设。模型只记录 Server 观察到的结果。Agent 磁盘、nginx、网络和 Store 快照恢复须另行组合，不能用服务端行推导远端实际状态。
