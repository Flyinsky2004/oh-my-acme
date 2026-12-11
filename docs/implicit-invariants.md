# 隐式不变量台账

代码基线 `c1f5bcfc37a72c6ce3df9b36bf3374e4bf9695dd`。下文的谓词范围由其前置条件限定。`s → s′` 表示该行指定入口的一次转换，`pre/post` 表示该次调用中相应的观察点。模型判据 `S*` 和 `L*` 的可达域、归纳论证和反例见[可执行模型说明](../verification/invariants/README.md)。静态条目是对指定实现分支的审查，待映射条件列在末节。

## Store

| ID 与量化谓词 | 前提、入口和异常或并发路径 |
| --- | --- |
| **ST-1 快照和回调隔离。** 对每次成功 `State()` 返回的快照 `r`，修改 `r` 的任一受支持可变字段后，活动图对应字段保持原值。对每个 `WithState` 候选 `n`，若回调失败则不发布 `n`。S1/S2。 | 单实例，同一把锁保护 `State/Save/WithState`。JSON 新对象和形状恢复处理常用 map、slice 和指针。`WithState` 返回克隆错误，`State` 克隆失败会 panic。成功事务以 `s.state = next` 移交候选，调用者随后需停止通过候选引用修改它。`commit=false` 仍发布内存，磁盘文件保持原值（S4）。[快照与提交](../internal/store/store.go#L116) · [WithState](../internal/store/store.go#L202) |
| **ST-2 事务发布顺序。** 对每个成功的持久化 `WithState`，`primary_renamed(n)` 先于 `live_published(n)`。若回调或主文件改名报错，`live′ = live_pre ∧ primary′ = primary_pre`，且其他同实例调用无法进入持锁区。S2/S3/S9。 | 假设常规文件、无外部写者，同目录改名按单次原子替换解释。保存之前可能已经将上一份主文件转成备份。最终主改名失败时，`backup′` 可变成原主文件，S8 的三步轨迹说明该预期与主文件承诺的差别。进程在主改名前后停止时，由内核可见的主文件决定重开内容（S5/S10）。文件 `Sync` 与目录项的掉电持久性须分别证明。[Save 和 WithState](../internal/store/store.go#L189) · [备份和替换](../internal/store/store.go#L228) · [文件同步](../internal/store/store.go#L467) |
| **ST-3 回退来源一致。** 对每次因主文件解码错误而成功返回的 `load`，目标是 `live′ = DecodeFresh(backup_pre)` 且 `primary′ = backup_pre`。S6 通过，S7 有基线反例。 | 备份有效且版本匹配，主文件修复成功。实现对同一个 `st` 先后解码并将备份原始字节写回磁盘。JSON 语法错误会在填充目标前被拒绝，类型错误允许留下部分字段。备份中的 JSON 对象解码到已分配的 map 时会保留未覆盖的已有键。这里的代表是仅存在于主文件的普通证书配置项。若备份含同一键或对应字段为 `null`，该 map 项路径不同。后续归 Store 的 `load`，在新 `domain.State` 解码并校验备份，只发布验证过的对象。[load](../internal/store/store.go#L74) · [State 的 map](../internal/domain/types.go#L230) |
| **ST-4 启动迁移顺序。** 对每次 `TransformSnapshots`，两份存在的快照均通过读取、解码与回调后，才尝试第一笔快照写入。若两份均变且提交成功，备份改名先于主改名，主改名先于活动对象替换。 | 启动期、独占 Store。备份写失败时在写主文件前返回，主写失败时已替换的备份可保留。两份快照各自编码和同步，第一笔写入前的验证不包含未来的序列化、同步及改名故障。两步迁移和故障边界尚未进入 Store 模型。[TransformSnapshots](../internal/store/store.go#L502) · [Server 初始化调用](../internal/server/two_factor_encryption.go#L69) |

## Server 与生命周期

| ID 与量化谓词 | 前提、入口和异常或并发路径 |
| --- | --- |
| **SV-1 认领互斥。** 对每个良态证书 `c`，`count(active issue/renew tasks for c) ≤ 1` 且 `¬(c.issue=running ∧ c.deploy=running)`。对已有活动任务的重复认领，成功返回沿用原 `TaskID`。L1/L2。 | 单 Store，初始活动任务和聚合状态一致，入口为 `StartIssue/StartDeploy/StartDeployToAgents`。签发先查持久化任务再查部署状态，部署查 `IssueStatus`。`claimIssue/startDeploy` 在同一事务设置状态。重复路径可能仍尝试保存，保存失败不会新增认领。并发编辑或删除证书配置在运行中被对应入口拒绝。`DeployCert/DeployAll` 是可单独调用的辅助入口，未纳入认领关系。[签发](../internal/server/service.go#L155) · [部署](../internal/server/service.go#L381) · [编辑和删除](../internal/server/service.go#L70) |
| **SV-2 版本和部署结果作用域。** 对每次成功版本发布，`rows′ = ∅`。对每次成功选中认领，`targets′=targets ∧ queue=ordered_unique(selection) ∧ ∀a∈queue: a∈targets_pre∩registered_pre`。对每次已提交的正常收尾，`deploy′=success ⇔ current≠∅ ∧ queue_at_claim≠∅ ∧ ∀a∈queue_at_claim: row[a]=(success,current)`。L3–L6。 | 选中模式在锁内验证并去重，空选中拒绝。全量模式复制当时的配置列表，未做相同的成员检查。队列顺序属于 worker，每个目标以独立超时尝试，失败不取消后续项。`DeployStatus` 记录上一轮汇总，发布新版本可以清空行而保留汇总。待判断全部当前目标时读 `certificateDeploymentComplete`。L12 的四步轨迹显示子集成功并不满足全量量词。[版本发布](../internal/server/service.go#L269) · [队列](../internal/server/service.go#L394) · [收尾](../internal/server/service.go#L525) · [两种完成判断](../internal/server/web.go#L709) |
| **SV-3 删除与迟到记录。** 目标谓词为对每次删除提交后及随后部署结果提交，`∀a∈keys(c.Deploys): a∈registered`。L8 有基线反例。 | `DeleteAgent` 在一个事务里清注册及目标和行。已排定队列仍含被删除项，`DeployCert` 发现不存在后调用 `recordDeploy`，后者只确认 `c` 存在并重新建行。逻辑收尾可看到原选择仍含已删项。后续归 Server 的 `recordDeploy` 与 `finishDeploy`，将存在性和认领世代复核置于结果事务，明确定义删除项如何计入汇总。[删除](../internal/server/control.go#L261) · [Worker 读快照](../internal/server/service.go#L470) · [结果提交](../internal/server/service.go#L614) |
| **SV-4 队列排空和持久化收尾。** 目标谓词为 `worker_returned(c,run) ⇒ ¬running(c,run)`，以及 `finishDeploy_committed(c,run) ⇒ ∀a∈captured(run): row[a].status ≠ running`（缺行可接受）。L9/L10/L11 有基线反例。 | 认领成功后，签发失败的收尾、逐个部署结果和部署汇总各自提交，调用方丢弃相应写入错误。队首消费是局部进度，可与持久化行滞留并存。成功提交启动清理时会结束旧任务及运行汇总中的运行行（L7）。启动清理也丢弃写错误，且仅扫描汇总为运行的部署行。后续归 Server 事务接口与重启恢复，传递提交错误并定义重试、所有权释放及失败汇总和行的收敛规则。[签发失败](../internal/server/service.go#L305) · [部署收尾](../internal/server/service.go#L545) · [结果提交](../internal/server/service.go#L614) · [启动清理](../internal/server/server.go#L257) |
| **SV-5 注册消耗守恒。** 对一个有效 token 的同一生命周期，`count(successful consumption commits) ≤ 1`。每次消耗提交把 `UsedAt`、注册行及仍存在证书的目标追加一并发布。 | 防御性静态谓词。入口为同一 Store 下的注册事务，签发身份与早期检查发生在它之前。拒绝或写失败不发布修改，并发请求由锁内重新校验决定，已经删除的证书跳过。模型没有时间、TLS 或响应发送语义。[令牌消费和追加](../internal/server/control.go#L117) · [消费判断](../internal/server/control.go#L188) |
| **SV-6 备份与 PEM 可达性。** 候选全局谓词为 `∀snapshot∈{primary, recoverable_backup}, ∀v∈Current(snapshot): allFourFilesReadable(v)`。目前只有正常发布前写完四文件的局部谓词能由代码支撑。 | 当前版本成功替换之前写四个文件，状态提交后尽力删除旧版本。良态抽象序列中，`v1` 当前 → `v2` 发布并把含 `v1` 的旧主元数据留为备份 → 清除 `v1` 文件。若没有另一笔状态保存刷新备份，备份回退可恢复无对应文件的 `Current`。同类缺口存在于删除证书后立即删目录，以及文件先写、元数据提交失败时可能留下孤儿。后续归 Server/Store 文件保留策略，按主备引用延后回收，单独处理孤儿和清理重试。组合模型待建。[写入文件](../internal/store/store.go#L293) · [备份轮转](../internal/store/store.go#L239) · [发布后清旧版](../internal/server/service.go#L269) · [删除证书](../internal/server/service.go#L108) |

## Agent、Updater、ACME、PKI、前端和安装

| ID 与量化谓词 | 前提、入口和异常或并发路径 |
| --- | --- |
| **AG-1 验证先于文件发布。** 对同一 Agent 实例，经 `handleDeploy` 进入任一文件写的调用，须先通过域名条件及 `verifyCertMaterial`；任意两次该入口的文件发布临界区不重叠。 | 防御性静态检查。部署材料检查覆盖叶证书一致性、私钥匹配、叶约束、链和附带 CA 的一致性。解码或验证失败立即返回。进程内 `deployMu` 不覆盖其他进程或更新入口。模型未引入材料或请求。[入口和互斥](../internal/agent/agent.go#L191) · [发布前验证](../internal/agent/agent.go#L222) · [材料检查](../internal/agent/verify.go#L43) |
| **AG-2 回滚与服务恢复。** 对每个受管理文件 `f`，若部署发布后的回滚完全成功，已备份项恢复前值，首次部署已发布的无备份项被移除。具有 nginx 的调用若首次重载出错，则只有文件回滚成功才尝试服务恢复。 | 单 Agent 进程，无外部并写，逐次改名和删除按文件解释。备份、替换或 nginx 检测失败各有错误出口，回滚也可失败并报告不确定状态。收尾清备份失败只记警告。若本来没有 nginx，文件发布成功可以返回 `not-found`。多文件对外观察与进程中途终止待建模。[逐文件发布与回滚](../internal/agent/files.go#L221) · [Agent 错误分支](../internal/agent/agent.go#L260) |
| **UP-1 完整归档先于替换。** 对每个 `installRelease` 到达目标可执行文件改名的操作，所选归档摘要匹配清单，预期二进制提取成功，暂存文件已写入、同步并关闭。 | 防御性静态检查。适用于正常 Updater 入口、可信发布元数据和本地目标目录。摘要或暂存失败提前返回。Linux 目录同步在改名之后，若失败，Updater 返回非空版本加错误。现有 Server 和 Agent 调用把错误记为失败并退出该路径，不发重启信号，运行版本与磁盘版本可能分离。后续归 Updater 调用接口，需单独验证已替换状态如何被上层接收和对账。[安装前检查](../internal/updater/updater.go#L209) · [替换和目录同步](../internal/updater/updater.go#L371) · [Server 调用](../internal/server/update.go#L59) · [Agent 调用](../internal/agent/agent.go#L162) |
| **UP-2 Agent 版本观测。** 对 Server 的每次 `updateAgent` 成功状态提交，须先收到 Agent 的成功响应，再从健康刷新后的 Store 快照观察到 `Version=target`。 | 正常 `StartAgentUpdate` 路径；Agent 更新入口以 `TryLock` 排斥重入。目标 Agent 在等待中可能删除，观察可能超时。快照与终态写入间可发生并发刷新或删除，此谓词只约束提交之前有观察证据。Updater 自身没有部署队列或健康状态所有权。[Server 调度和观测](../internal/server/service.go#L681) · [Agent 更新锁](../internal/agent/agent.go#L144) |
| **AC-1 DNS 清理责任。** 对每次 `Issue` 的已跟踪集合 `created`，只要 defer 正常执行且每个清理调用均返回，`∀r∈created` 都会按其记录 ID 和 zone 尝试一次删除。 | 入口于 provider 创建返回成功后追加本次记录。某项清理失败会记录日志并继续，成功删除、异常中止和远端实际状态需另行验证。ACME 发起此流程但不拥有 Server 活动任务，调用结果只是生命周期模型的成功或失败事件。[清理及记录追加](../internal/acme/service.go#L187) · [按记录删除](../internal/acme/helpers.go#L55) |
| **AC-2 证书输出形状。** 对每次 `splitAndMarshalChain` 成功，`leaf = parse(chain[0])`，`fullchainPEM = certPEM ∥ caPEM`，且后缀保留输入颁发者顺序。 | 空链或叶解码错误返回，发证和私钥编码是独立错误点。该 helper 对输出组织有所有权；完整链信任语义由调用链另行确认。模型没有 CA 或网络行为。[结果组装](../internal/acme/service.go#L265) · [PEM 组装](../internal/acme/helpers.go#L228) |
| **PK-1 身份用途和签名。** 对每次 `SignAgentCSR` 成功，CSR 解析与自签名检查先于签发，返回叶使用 CSR 公钥且用途为 `ServerAuth`。对每次 `SignServerClientIdentity` 成功，叶用途为 `ClientAuth`。两者都使用非 CA 的身份模板。 | 防御性静态检查。假设有效 CA 和调用方提供的 IP；任何解析、生成、签名或编码错误直接返回。PKI 拥有构造过程，启动或 Agent 注册代码拥有持久化与信任配置。模型没有密钥材料、授权请求或绕过流程。[模板和各入口](../internal/pki/pki.go#L121) · [Agent CSR](../internal/pki/pki.go#L178) |
| **FE-1 选择与提交。** 对每个存在必需控件的部署表单，执行 `updateDeploySelection` 后，`submit.disabled ⇔ checked_enabled_count=0 ∨ submitting`。对应 HTMX 提交前对零选中取消请求。成功后重用 Server 返回的行或关闭对话框。 | 浏览器拥有 DOM/UI 状态。表单可能来自旧快照，Server 请求入口必须重新审查目标（SV-2）。响应无论成功或失败都会清在途标记，失败时允许复核选择。没有 DOM 事件或浏览器调度模型。[计数](../internal/server/web/static/app.js#L25) · [请求事件](../internal/server/web/static/app.js#L142) · [Server 表单入口](../internal/server/web.go#L638) |
| **FE-2 受保护变更与 HTMX 导航。** 对每次走 `secure(auth(handler))` 的变更，在调用 handler 前满足 `originAllowed(r)`、`prepareBody` 成功且读体后的会话存在并通过会话 token 校验。对每次 `Web.redirect` 的 HTMX 分支，返回 `204`、`HX-Redirect` 且无响应正文。 | 静态谓词仅覆盖接入这些包装器的路由。会话可能在读体期间撤销，会再次查询。`originAllowed` 明确包含无 Origin/Referer 时的判定。导航谓词按 helper 实际契约，本身不涉及 Store 写入。[中间件](../internal/server/web.go#L130) · [来源判据](../internal/server/web_origin.go#L78) · [会话 token 检查](../internal/server/web_csrf.go#L71) · [导航](../internal/server/web.go#L265) |
| **IN-1 安装与配置保留。** 对任一脚本正常路径，到达 `install` 前完成平台归档摘要检查、解包与可执行文件检查。若发现既有 `config.json`，该次脚本的配置分支跳过重写。 | 假设单次运行、根权限、稳定本地路径及正常命令语义。安装器分别写配置、二进制及 unit，再启动服务。任一子操作失败可留下先前的部分修改，安装过程尚无组合回滚模型。Server 在输出成功前检查 `is-active`，Agent 的完成输出前只有 `restart` 和等待。后续归安装流程，单独定义二进制替换、服务启动、健康和注册完成的谓词。[Agent 脚本](../agent/install.sh#L120) · [Server 脚本](../server/install.sh#L110) |

## 待建立的模拟关系和归属

| 归属 | 需要建立的关系与验证条件 |
| --- | --- |
| Store | `cloneState/preserveStateShape` 对 `domain.State` 中全部嵌套引用的映射，尤其是省略字段形状和成功回调后的所有权。`TransformSnapshots` 对主、备、活动状态的三者关系。把普通 I/O、进程停机、掉电、目录项同步和多实例写者分别建模。 |
| Server + Store | 将元数据备份历史与证书四文件的写入、清理、读取和进程重启合成关系（SV-6）。为 L8–L11 建立本地回归接口，区分队列所有权、写入错误、被删目标与历史汇总；同时覆盖启动清理提交失败。将证书变更、旧任务、注册绑定、调度时钟和运行上下文纳入关系。 |
| Agent + Server | 将 Server 观察到的响应与 Agent 文件系统、回滚成功、nginx 实际加载、进程终止的状态联系起来。同实例互斥只约束临界区的执行，服务状态需要独立观察。 |
| Updater + 安装 | 对齐下载选项、替换后同步错误、运行版本与磁盘版本；区分脚本逐步失败及 systemd/健康观察。 |
| ACME + PKI | 把 CA/Provider 的响应、时间和清理结果建成防御性契约；另定义密钥生成、装载、用途与持久化的边界。 |
| 前端 + Server | 对应 DOM 选择、响应顺序、异步刷新和提交时的 Server 快照，保留 HTTP/HTMX 的页面导航规则。 |
