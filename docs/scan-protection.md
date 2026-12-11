# 入站 HTTP 被动扫描防护说明

本文档说明 `oh-my-acme` 服务端入站 HTTP 被动扫描防护的设计、源码接线、默认阈值、反代与正常流量兼容策略、日志脱敏规范、误判恢复方式，以及应用层防御无法覆盖的网络层边界。文档结论均基于当前仓库源码核对。

## 1. 防护覆盖范围与接线

### 1.1 Server Web 入口与控制端入口

[cmd/server/main.go](../cmd/server/main.go) 在启动两个 HTTP 监听服务时，分别对已有 Handler 安装独立实例：

- **Web UI 入口（`surface=web`）**：`srv.ListenAndServeWeb(srv.WrapWebHandler(web.Handler()))`
  - 默认监听 `127.0.0.1:8080`（可通过 `web_listen` / `web_port` 配置），通常位于反向代理之后。
  - 包裹在 [internal/server/web.go](../internal/server/web.go) 的 `w.secure(mux)` 外侧，命中高置信度前置扫描特征的请求在进入 `"GET /"` 通配重定向到 `/login`（302）或任何业务路由之前即被拦截。
  - 保留原有 Web 安全机制不变（`X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy`、`Cache-Control`、Origin/Referer 同源校验、CSRF Token、请求体大小与读超时、`sourceLimiter` 30 次/分钟来源限流、Argon2 `workGate`、密码通过后的 10 次/分钟 2FA 账户额度）。
  - Web 路径不依赖响应状态码分类，放行请求直接透传原始 `http.ResponseWriter`，不干扰 `http.ResponseController.SetReadDeadline`。
- **控制端入口（`surface=control`）**：`srv.ListenAndServeControl(srv.WrapControlHandler(srv.ControlHandler()))`
  - 默认监听 `0.0.0.0:9444`（可通过 `control_listen` / `control_port` 配置），对外提供 HTTPS 入口。
  - [internal/server/server.go](../internal/server/server.go) 的 `ControlTLSConfig` 使用 `MinVersion: tls.VersionTLS12` 与 `ClientAuth: tls.RequestClientCert`（首次注册时 Agent 尚未持有客户端证书；需注意 `tls.RequestClientCert` 仅请求客户端证书而不强制校验证书链，注册认证由 [internal/server/control.go](../internal/server/control.go) 的 `handleRegister` 校验一次性 Token，并以 `http.MaxBytesReader` 将请求体限制为 256 KiB）。
  - 唯一业务路由为 `POST /v1/register`。包装层补齐基础响应加固头（`X-Content-Type-Options: nosniff`、`Cache-Control: no-store`），并通过实现 `Unwrap() http.ResponseWriter` 的 `scanStatusObserver` 观察响应状态码，同时保持 `http.ResponseController` 可用。
- **两端隔离**：Web 与控制端各自持有独立的内部 `scanGuard` 实例（独立状态表、锁、计数、封禁表与日志限速桶）。Web 入口触发的临时封禁不会影响控制端的 Agent 注册，反之亦然。

### 1.2 Agent 监听器的既有防护核对

经核对 [cmd/agent/main.go](../cmd/agent/main.go)、[internal/agent/access.go](../internal/agent/access.go) 与 [internal/agent/agent.go](../internal/agent/agent.go)，Agent 监听器已具备独立且更靠前的接入控制，不接入上述服务端 HTTP 扫描防护：

1. **TLS 握手前来源白名单**：`cmd/agent/main.go` 在 `net.Listen("tcp", addr)` 之后、创建 TLS 监听器之前调用 `agent.RestrictListener(ln, cfg.AllowedServerCIDRs, log)`。非白名单来源在 `Accept()` 阶段即关闭 TCP 连接，不进入 TLS 握手与 HTTP 解析；拒绝日志限制为 `Debug` 级别以避免日志放大。
2. **来源白名单初始化**：首次注册将实际连接到的 Server 对端 IP 保存为精确主机前缀（IPv4 `/32` 或 IPv6 `/128`）；旧版升级配置启动时从 `server_url` 解析并持久化；空白名单直接拒绝启动。
3. **强制双向 TLS（mTLS）**：`Agent.TLSConfig()` 配置 `ClientAuth: tls.RequireAndVerifyClientCert`、`ClientCAs`（来自 `server_ca_file`）与 `MinVersion: tls.VersionTLS12`，所有 Agent mTLS 受保护 HTTP 路由均位于上述来源白名单与强制 mTLS 之后（此处不穷举具体路由，避免与独立 mTLS 分支新增路由漂移）。

## 2. 来源判定、封禁粒度与反代安全

核心实现位于 [internal/server/scan_guard.go](../internal/server/scan_guard.go) 的 `resolveSource`：

- **Web 入口来源判定**：复用 [internal/server/web_login_history.go](../internal/server/web_login_history.go) 的 `loginClientIP` 与 `trustedProxyIP`。
  - 直连对端不在 `trusted_proxies` 中时，完全忽略客户端私自声明的 `X-Forwarded-For` / `X-Real-IP`，直接使用连接对端 IP。
  - 直连对端命中 `trusted_proxies` 时，按现有逻辑从最接近代理的一端反向遍历 `X-Forwarded-For`，停在第一个非可信代理地址；无 `X-Forwarded-For` 时退回有效的 `X-Real-IP`。
  - **代理回退保护**：若因转发头缺失、格式非法或转发链全部为可信代理而回退到已配置的 `trusted_proxies` 地址，该来源标记为不可封禁（`ban_skipped=trusted_proxy`），绝不封禁反向代理本身；但其高置信度前置扫描请求仍会被立即拒绝（返回通用 `404`），仅放行正常路径。
- **控制端入口来源判定**：只读取 `r.RemoteAddr` 的连接对端 IP，即使配置了 `trusted_proxies` 也完全忽略所有转发头。
- **避免共享封禁与不可靠来源封禁**：
  - 无法解析为合法 IP 或携带 IPv6 zone（如 `%eth0`）的来源归类为 `unknown`（`ban_skipped=invalid_source`），不进入封禁表。
  - 回环地址（`127.0.0.0/8`、`::1`）标记为 `ban_skipped=loopback`，不进入封禁表。默认 `web_listen=127.0.0.1` 部署在本机反代后、即便忘记配置 `trusted_proxies`，也不会因回环地址共享封禁而锁死管理员。
  - 未指定地址、链路本地地址与多播地址标记为 `ban_skipped=non_routable`，不进入封禁表。
  - IPv4 映射的 IPv6 地址（如 `::ffff:203.0.113.10`）先经 `Unmap()` 还原为 IPv4 再参与判断与记录。
  - 上述不可封禁来源命中高置信度前置扫描特征时，同样立即返回通用 `404` + 基础安全头，不透传给业务 Handler，也不累加封禁。
- **封禁粒度（抗 IPv6 放大）**：
  - IPv4：按单个主机地址（`/32`）独立计数与封禁。
  - IPv6：按 `/64` 前缀（如 `2001:db8:abcd:1234::/64`）归一化计数与封禁，防止同一 `/64` 分配内轮换低 64 位接口标识绕过阈值或撑爆内存/日志。豁免检查（`scan_exempt_cidrs`）在 `/64` 归一化前对精确 IP 执行。

## 3. 分类策略与保守默认参数

### 3.1 默认阈值、响应与容量参数

| 参数 | Web (`surface=web`) | 控制端 (`surface=control`) | 说明 |
| --- | --- | --- | --- |
| 默认状态 | 启用 | 启用 | 兼容既有 `config.json`，无需改动配置即可生效 |
| 统计窗口 | `2m` | `2m` | 超过窗口未达阈值的零散命中自动清零 |
| 触发阈值 | `5` 分 | `10` 分 | Web 高置信探测计 `1` 分（5 次封禁）；控制端高置信探测计 `2` 分（5 次封禁），控制端特定失败状态计 `1` 分（10 次封禁） |
| 临时封禁时长 | `10m` | `10m` | 到期自动解封，无需手工清理 |
| 高置信探测阈值前拒绝 | `404` + 基础安全头（纯文本 `Not Found`） | `404` + 基础安全头（JSON `{"error":"not found"}`） | 不调用业务 Handler，不透出分类规则；同样适用于不可封禁来源与表满新源 |
| 达到阈值及封禁期拒绝 | `429` + `Retry-After` + 基础安全头（纯文本 `Too Many Requests`） | `429` + `Retry-After` + 基础安全头（JSON `{"error":"too many requests"}`） | 不调用业务 Handler，不透出触发规则、原因代码或阈值 |
| 单端最大记录容量 | `4096` | `4096` | 写入前清理尾部过期项（单次最多 `16` 条）；满载时仅淘汰最久未见的未封禁项。若全表均为未到期有效封禁，**不提前淘汰任何有效封禁**且不写入新源（日志记 `ban_skipped=capacity_full`），新源高置信探测仍立即返回 `404` |
| 同源封禁日志冷却 | `60s` | `60s` | 已封禁来源持续请求时不逐条刷屏 |
| 全局日志令牌桶 | 突发 `20` 条，每 `1s` 恢复 `1` 条（持续上限 `60` 条/分钟） | 突发 `20` 条，每 `1s` 恢复 `1` 条（持续上限 `60` 条/分钟） | 限流期间累计 `suppressed_logs`，下次放行日志时附带报告 |

### 3.2 高置信度分类规则与正常流量放行策略

**前置高置信度规则（Web 与控制端共用；除 `scan_exempt_cidrs` 显式豁免来源外，命中即短路拒绝，绝不进入业务 Handler）**：

- `disallowed_method`：本 HTTP 服务不适用的代理、诊断或 WebDAV 方法（`CONNECT`、`TRACE`、`TRACK`、`PROPFIND`、`PROPPATCH`、`MKCOL`、`COPY`、`MOVE`、`LOCK`、`UNLOCK`、`SEARCH`、`REPORT`、`MKCALENDAR`、`CHECKOUT`、`PRI`）。
- `proxy_probe`：非 `http`/`https` 协议目标，或绝对 URI 中目标主机与 `Host` 不一致的开放代理探测。
- `path_traversal`：原始或解码路径中出现 `..` 路径段、`%2e%2e`、`%252e`、`..%2f`、`%2f..`、反斜杠、`%5c`、NUL 字节（`%00` / `\x00`），或 `/etc/passwd`、`/etc/shadow`、`/proc/self/`、`/win.ini`、`/boot.ini`。
- `sensitive_dotfile`：敏感隐藏文件或目录段（`.env`、`.env.*`、`.git`、`.svn`、`.hg`、`.bzr`、`.htaccess`、`.htpasswd`、`.aws`、`.ssh`、`.kube`、`.docker`、`.npmrc`、`.pypirc`、`.netrc`、`.ds_store`、`.bashrc`、`.bash_history`、`.profile`）。**明确排除 `/.well-known` 及 `/.well-known/`**。
- `probe_path`：与本 Go 服务完全无关的高置信度 CMS/后台/调试/凭据探测路径（如 `/wp-admin`、`/wp-login.php`、`/xmlrpc.php`、`/phpmyadmin`、`/adminer`、`/vendor/phpunit`、`/cgi-bin`、`/actuator`、`/jolokia`、`/debug/pprof`、`/server-status`、`/latest/meta-data`、`/config.json`、`/state.json` 等）以及 `/static/` 之外的外部脚本/备份后缀（`.php`、`.asp`、`.aspx`、`.jsp`、`.cgi`、`.pl`、`.cfm`、`.sql`、`.bak`、`.swp` 等）。

**控制端后置状态分类（仅 `surface=control`，仅对未命中前置规则并由控制端处理完成的请求生效）**：

- `control_auth_failed`：响应 `403`（无效、过期或绑定不匹配的注册 Token）。
- `control_bad_request`：响应 `400` 或 `413`（畸形 JSON、非法端口/CSR 或超长请求体）。
- `control_method_not_allowed`：响应 `405`（对 `/v1/register` 使用非 `POST` 方法）。
- `control_unknown_path`：对非根路径响应 `404`；`GET /` 与 `HEAD /` 明确不计分。

**明确不触发扫描拒绝或封禁的正常流量**：

- `scan_exempt_cidrs` 命中的显式豁免来源（保留正常透传行为，不计分、不拦截、不封禁）。
- Web 根路径 `GET /`、`HEAD /`，登录页 `GET /login`，登录与初始化提交 `POST /login`、`POST /setup`（含密码或验证码输入错误，仍由既有登录限流负责）。
- 全部已登录管理页面、HTMX 局部刷新、证书签发/下发、旧/新 Agent 安装命令与批量更新界面。
- `/static/*` 下所有静态资源（含缺失静态文件的 404，除非包含路径穿越或不允许的方法）。
- 浏览器与标准探测常见路径（`/favicon.ico`、`/robots.txt`、`/.well-known/*`）及 Web 端普通零散 404。
- 控制端合法 `POST /v1/register`（返回 `200`）、服务端内部错误（`5xx`）、根路径 `GET /` / `HEAD /`，以及阈值以下（2 分钟内少于 10 次）的偶发注册重试失败或零散 404。

## 4. 结构化日志规范与脱敏边界

所有扫描防护日志使用 `slog` 的 `Warn` 级别（默认 `log_level=info` 可见），固定消息为 `inbound scan guard`，仅输出以下受控字段：

- `surface`：固定值 `web` 或 `control`
- `action`：固定值 `observed`、`banned` 或 `blocked`
- `source`：经 `netip` 规范化后的 IPv4 `/32`、IPv6 `/64`、未封禁回环/代理规范 IP，或 `unknown`
- `reason`：上述 9 个固定枚举原因代码之一
- `count`：当前窗口内命中次数（`blocked` 汇总日志中为封禁期间拦截次数）
- `banned`：布尔值，表示该来源当前是否处于封禁状态
- `ban_until` / `retry_after_seconds`：仅在 `banned=true` 时输出，分别为 UTC RFC3339 到期时间与剩余秒数
- `ban_skipped`：仅在来源未计入封禁表时输出（`trusted_proxy`、`loopback`、`invalid_source`、`non_routable`、`capacity_full`）
- `suppressed_logs`：仅在全局日志限速丢弃过条目时输出累计抑制数

**严禁写入日志的内容**：凭据、查询参数、`Cookie`、`Authorization`、一次性 Token、请求正文、`User-Agent`、`Referer`、`X-Forwarded-*` 原文、原始请求路径及原始未净化方法名均不会进入日志字段。

## 5. 可信代理配置与误判恢复

### 5.1 配置项说明（[internal/server/config.go](../internal/server/config.go)）

已有 `config.json` 无需改动即可默认启用。按需可配置以下可选字段：

```json
{
  "trusted_proxies": ["127.0.0.1/32", "::1/128"],
  "scan_exempt_cidrs": ["198.51.100.10/32"],
  "scan_protection_disabled": false
}
```

- `trusted_proxies`：与登录记录、Origin 校验共用同一配置。反向代理应覆盖客户端提交的 `X-Forwarded-Proto` / `X-Forwarded-Host`，并覆盖或正确追加真实来源 IP。
- `scan_exempt_cidrs`：可选豁免 IP 或 CIDR 列表（支持单 IP 或前缀），命中后跳过扫描拦截、计分与临时封禁，适用于固定运维出口或授权内部监控探针。格式无效的条目会在启动时以 `Warn` 日志记录数量并忽略，不会阻断启动，也不会扩大豁免范围。
- `scan_protection_disabled`：设为 `true` 时完全关闭 Web 与控制端的扫描防护包装，作为紧急回退开关。

### 5.2 误判恢复方式

1. **自动恢复**：所有封禁均仅保存在进程内存中，默认 `10m` 后自动过期；客户端可根据响应头 `Retry-After` 等待恢复。
2. **立即解除（重启服务）**：执行 `sudo systemctl restart oh-my-acme-server` 会清空内存封禁表，不影响磁盘中的 `state.json` 或证书数据。
3. **排查反代配置**：若反向代理后出现多用户共享限流或日志频繁出现 `ban_skipped=loopback` / `ban_skipped=trusted_proxy`，请核对 `trusted_proxies` 与代理转发头设置。
4. **长期豁免或关闭**：对可信固定来源加入 `scan_exempt_cidrs`，或在排查期间将 `scan_protection_disabled` 设为 `true` 后重启。

## 6. 回归测试与静态边界

### 6.1 合成回归测试覆盖

[internal/server/scan_guard_test.go](../internal/server/scan_guard_test.go) 仅使用本地合成 HTTP 请求与直接状态断言，覆盖以下关键回归风险：

- `TestScanGuardWebTrustedProxyAndFallbackSafety`：直连伪造转发头、可信代理链、高置信探测阈值前立即 `404` 且不调用业务 Handler、代理回退与回环/非法/带 zone 来源不进封禁表且高置信探测仍立即 `404`、显式豁免网段放行与非法豁免条目处理。
- `TestScanGuardSurfaceIsolationAndControlPeerOnly`：Web 与控制端状态隔离、控制端忽略转发头、高置信探测立即 `404`/`429` 及响应加固头检查。
- `TestScanGuardNormalTrafficAndClassification`：普通路由/登录失败/静态资源/零散 404 保持原样不误封、控制端根路径放行、控制端前置高置信探测立即返回通用 JSON `404` 且不双计、控制端重复 `403` 阈值封禁与无规则泄露 `429` JSON。
- `TestScanGuardExpiryIPv6AndResponseController`：IPv6 `/64` 聚合、确定性时钟自动解封、无规则泄露 `404`/`429` 响应，以及两端对 `http.ResponseController.SetReadDeadline` 的透传。
- `TestScanGuardBoundsSanitizedLogsAndConcurrency`：状态表全为未到期封禁时不提前淘汰有效封禁、容量不足的新源高置信探测仍立即返回 `404`、全局日志突发限速、敏感信息脱敏、关闭开关及多协程并发安全。

### 6.2 未覆盖的网络层与交付边界

本组件属于**应用层（L7）HTTP 被动观察与临时 IP 封禁**，存在以下明确边界：

- **无法观测或阻断的流量**：
  - 未完成 TLS 握手的连接、TLS 握手洪峰或无效 TLS ClientHello 扫描；
  - 纯 TCP SYN 扫描、端口扫描、空连接或非 HTTP 协议流量；
  - 在到达 `oh-my-acme-server` 之前即被上游反向代理、负载均衡器或 CDN 拦截/终结的扫描请求。
- **源码交付范围**：本次交付仅修改仓库白名单内的 Go 源码与文档，不包含宿主机防火墙（如 `nftables` / `iptables` / `ufw`）或反向代理配置变更；如需 L3/L4 或 TLS 层限流，请在宿主机防火墙或前置反向代理中配合实施。
