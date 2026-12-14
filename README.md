# oh-my-acme

单用户自用的 ACME 证书集中管理工具 —— 轻量、接近 `acme.sh` 的使用方式。

- **Server**：通过 Web UI 统一申请、续期通配符和公网 IP 证书，并下发给多台 Agent。
- **Agent**：安装到目标服务器，接收证书、原子替换、校验 Nginx 配置并 `reload`。

## 特性

- Go 原生 ACME，支持通配符证书（`example.com` + `*.example.com`）
- DNS-01 验证，Cloudflare（`CF_Token` / `CF_Zone_ID` / `CF_Account_ID`）
- 公网 IPv4 / IPv6 证书：Agent 可选启用 HTTP-01 Webroot 发布与清理挑战文件（默认关闭）
- 自动 / 手动续期，Agent 下发失败可在 Web UI 手动重试
- 手动下发前可选择本次同步的目标 Agent，支持全选 / 取消全选；自动续期仍下发到全部配置目标
- Web / Telegram 手动签发、下发前需确认域名与操作，下发确认中列明本次目标 Agent
- 启用 Telegram Bot 后，每次管理员登录成功都会向授权私聊发送登录通知（IP、设备、浏览器、指纹等）
- 内部自签 CA 的 mTLS 通信，不依赖任何第三方 CA
- Server 与 Agent 通过 GitHub Release 的 `install.sh` 安装为 systemd 服务；Server 可选缓存并分发 Agent 安装包，供无法访问 GitHub 的目标使用
- Web UI：Go 模板 + HTMX + 已编译 CSS，单二进制，简体中文，完全离线
- 按钮与导航使用 [Heroicons](https://heroicons.com/) 线框 SVG，图标与许可随程序内嵌

## 快速开始（开发）

```bash
go test ./...
go run ./cmd/server -config ./server/config.example.json
```

生产安装脚本随每个 GitHub Release 发布为 `install-server.sh` 和
`install-agent.sh`；源码位于 `server/install.sh` 与 `agent/install.sh`。

## Web 更新

支持更新功能的版本可以在 Web UI 中手动检测正式 Release：Server 在“设置”中选择更高版本自更新；Agent 在 Agent 列表中一键更新，Server 只发送目标版本号和（该 Agent 选择本 Server 分发时的）归档摘要，Agent 自行从固定 GitHub 仓库或 Server 分发地址下载并校验 SHA-256，不接受远程命令、URL 或路径。

`v0.1.0` 本身没有更新接口，因此从 `v0.1.0` 迁移到第一个支持 Web 更新的版本时，Server 和现有 Agent 都需要最后手动运行一次新版安装脚本。现有 Agent 已有 `config.json` 时只需传 `-version`，不需要重新注册；之后的版本才能通过 Web UI 升级。

## 服务端分发 Agent 安装包（可选，大陆网络）

目标机器无法稳定访问 GitHub 时，可让 Server 先从官方 GitHub Release 下载 Agent 安装包并缓存，再通过控制端口（默认 9444）分发给目标。来源按 Agent 单独选择：生成安装命令时选择，已注册 Agent 可在列表中切换。该功能只影响 Agent 的首次安装与 Web 一键更新，不改变 Server 自更新。没有配置默认值、也没有选择该来源的 Agent 或有效 Token 时，分发路由返回 404，其余路径与旧版本一致；一旦使用服务端分发，路由才会开放。

### 选择来源

- 在 Agent 页面生成安装命令时，“安装与更新来源”可选 `GitHub` 或 `本 Server 分发`。该选择记录在一次性 Token 中，注册后成为新 Agent 的安装与更新来源；注册时若服务端分发已不可用，新 Agent 的来源会回退为空并跟随配置默认值。
- 已注册 Agent 在 Agent 列表的“更新来源”列切换。修改只影响之后的 Web 更新；正在进行的更新已经收到本次决定，不会改变。
- 只有稳定 `vX.Y.Z` 版本、缓存目录安全且能生成控制端 TLS 公钥固定值时才可选择“本 Server 分发”；否则页面会显示不可用的原因。
- 分发路由只在有使用需求时开放：配置默认值为服务端分发，或存在选择该来源的 Agent/有效 Token 时，`/agent-dist/...` 才响应；否则返回 404。注册后一次性 Token 失效，由新 Agent 接替维持开启。

### 默认值

`config.json` 中的 `agent_dist_enabled` 只是没有显式选择的 Agent/Token 的默认来源，不是功能开关：

- `true`：默认来源为本 Server 分发；仅当服务端分发可用时生效，不可用时默认解析为 GitHub。
- 缺省或 `false`：默认使用 GitHub。
- `agent_dist_cache_dir`：可选缓存目录；留空使用 `<data_dir>/agent-dist`。
- 修改后执行 `sudo systemctl restart oh-my-acme-server` 生效。开发版或预发布版不提供服务端分发。

### 工作方式

1. 缓存按需获取：生成使用本 Server 分发的安装命令、Web 更新以 Server 为来源、或公开路由按需请求当前版本时，Server 会从官方 GitHub Release 下载当前版本的 `install-agent.sh`、`checksums.txt` 和两个 Linux 架构的 Agent 压缩包，校验 SHA-256 后缓存到 `<cache_dir>/<版本>/`。只有配置默认值、某台 Agent 或有效 Token 使用服务端分发时，启动后才会预取当前版本。
2. 使用本 Server 分发的安装命令改为从 `https://<控制端地址>:<控制端口>/agent-dist/<版本>/...` 下载，并带上 `-dist-base` 与 `-dist-pin`。
3. 选择本 Server 分发的 Agent 在 Web 一键更新时，Server 先确保目标版本已缓存，再由 Agent 从同一地址下载并按 Server 给出的摘要校验 SHA-256；Agent 只用配置中的 `server_url` 拼接该地址，不接受远程命令、URL 或路径。选择 GitHub 的 Agent 不会预取缓存，也不会收到摘要，仍从 GitHub 下载。
4. 公开分发路由仅在存在使用需求时开放，且只为当前 Server 版本按需拉取；更新目标版本由 Web 更新流程提前缓存。其他版本只有在缓存已完整时才提供，否则返回 404，不会因未认证请求去下载任意版本。

因此使用服务端分发的 Server 必须能访问 GitHub；目标只需要能访问控制端口。Server 需要代理时，可在 `/opt/oh-my-acme-server/server.env` 中设置 `HTTPS_PROXY` / `HTTP_PROXY`（Go 默认读取这些环境变量，安装脚本生成的 systemd 服务会加载该文件）。

### 注意事项

- 已注册的 Agent 需要先升级到包含该功能的二进制（可用新生成的安装命令重新安装一次，`config.json`、身份和证书都会保留），后续 Web 更新才会走 Server 分发；旧 Agent 二进制仍从 GitHub 更新。旧版本升级后的 Agent 没有显式来源，按配置默认值处理，可在 Agent 列表切换。
- 引导脚本用 `curl --pinnedpubkey` 固定控制端 TLS 公钥。Agent Web 更新时，Server 在只有自己能建立的 mTLS 请求中（独占 ClientAuth 身份）附带目标归档的 SHA-256，Agent 下载后按该摘要做端到端校验；内部 CA 只作为传输信任，普通 Agent 的 ServerAuth 证书无法伪造该摘要。旧 Agent 忽略该请求头，继续从 GitHub 更新。摘要与安装包仍来自同一 Release，**没有独立数字签名**，与现有 GitHub 流程的限制相同。
- 分发路由不需要认证，但只提供上述四个固定的公开 Release 文件，且 `{version}` 只接受 `vX.Y.Z` 正式版本；没有目录列表，也不接受任意路径或文件名。
- 缓存目录、版本子目录和缓存文件必须是真实路径（不能是符号链接）、由运行 Server 的用户拥有，且不能由组或其他用户写入。配置不安全时服务端分发不可用，并在启动日志记录一次警告（仅当默认值、某台 Agent 或有效 Token 使用服务端分发）；不安全的内容不会被提供。
- 缓存目录只是可再生成的公开数据。删除前先停止 Server；删除后，当前版本的安装和新的更新会重新从 GitHub 拉取。
- Server 自更新后不会自动删除旧版本缓存，已生成的旧版本安装命令在对应版本缓存仍完整时继续可用；若删除了旧版本缓存，请用新 Server 重新生成安装命令。
- Web 更新时各来源的行为：
  - 显式选择“本 Server 分发”的 Agent：Server 无法分发时更新直接报错，不会静默改走 GitHub；请在 Agent 列表切换为 GitHub，或修复分发能力（正式版本、缓存目录权限、控制端配置）后重试。
  - 来源为空（旧 Agent，或注册时因服务端分发不可用而回退）：跟随配置默认值；默认值在分发不可用时解析为 GitHub，因此更新走 GitHub 而不会报错。
  - 显式选择 GitHub：始终从 GitHub 更新。
  只有带着归档摘要的更新在向分发路由请求时收到 404（例如该版本缓存缺失），Agent 才回退到 GitHub。无法连接控制端口、TLS/证书错误和 Server 5xx 会让本次更新失败，不会静默改走 GitHub；摘要或完整性校验失败同样不会回退。

## 公网 IP 证书（HTTP-01 Webroot）

Agent 可在目标机器上按需发布 ACME HTTP-01 挑战文件，使证书用于裸公网 IPv4 / IPv6 地址。该功能默认关闭；未配置时 Agent 对挑战请求返回 `409`，已有域名证书的部署和续期不受影响。

HTTP-01 由 CA 从公网访问 80 端口读取挑战文件。仅支持全局可用的公网单播地址；私网、回环、链路本地、CGNAT、文档与基准测试地址、映射地址等会在签发和部署两处被拒绝，也不会被当作域名处理。

### 1. 升级主控与 Agent

Server 与 Agent 都需要升级到包含 IP 签发与 `http01_webroot` 支持的版本。只升级一端时 IP 签发会失败，域名证书不受影响。

已有 Agent 升级沿用安装脚本，脚本会保留现有 `config.json`、身份和证书，不需要重新注册：

```bash
sudo ./install-agent.sh -version vX.Y.Z
```

将 `vX.Y.Z` 替换为包含 IP 证书功能的实际发布版本号。

### 2. 创建专用 Webroot

由 root（或管理该机器的可信账户）预建专用目录。不要指向 `cert_dir`、Agent 配置或任何包含私钥的目录，也不要让网站进程（如 `www-data`）拥有写权限：

```bash
sudo install -d -o root -g root -m 0755 /var/lib/oh-my-acme/http01
```

Agent 只会在其中创建 `.well-known` 与 `.well-known/acme-challenge` 两级固定目录，并以 `0644` 写入单个挑战文件；清理时只删除 token 名对应且内容完全匹配的普通文件，不递归清空目录，不跟随符号链接。Webroot 及其父目录应保持仅可信账户可写。

### 3. 启用 Agent 配置

编辑 `/opt/oh-my-acme-agent/config.json`，加入绝对、规范（无尾随斜杠）的路径，保留其余字段：

```json
{
  "http01_webroot": "/var/lib/oh-my-acme/http01"
}
```

```bash
sudo chmod 600 /opt/oh-my-acme-agent/config.json
sudo systemctl restart oh-my-acme-agent
```

路径必须是已存在、非符号链接、且组和其他用户不可写的目录。配置无效时 Agent 仍会正常启动：只禁用 HTTP-01 并在日志记录安全警告，挑战请求固定返回 `409`，已有域名证书的部署和续期不受影响；不会回退到 `/var/www/html` 等默认目录。删除该字段即恢复关闭。

### 4. Nginx 发布挑战

80 端口需要一个匹配该 IP 的 `server`（或默认虚拟主机），把 `^~ /.well-known/acme-challenge/` 指向 Webroot。不要在这些 `server` 上使用 server 级别的重定向，否则 CA 的请求会被 301/302 带走；跳转应只放在 `location /` 中。

```nginx
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name 203.0.113.10;   # 替换为实际公网 IP；无匹配域名时用默认 server

    location ^~ /.well-known/acme-challenge/ {
        root /var/lib/oh-my-acme/http01;
        default_type text/plain;
        try_files $uri =404;
    }

    location / {
        return 404;
    }
}
```

- 80 端口已有默认站点时，把同样的 `location` 加进实际承接该 IP 的 `server`，并确认多个 `server` 之间 `server_name` / `default_server` 的选择。
- IPv6 需要 `listen [::]:80`，并在防火墙放行 80/tcp。
- 不要为此开放 Agent 管理端口（默认 9123），mTLS 控制面必须保持私有。

校验并加载：

```bash
sudo nginx -t && sudo systemctl reload nginx
```

可先放一个内容随机的临时文件，确认公网能读到确切内容（不要使用真实账号材料）：

```bash
sudo install -d -o root -g root -m 0755 /var/lib/oh-my-acme/http01/.well-known/acme-challenge
name="selftest-$(date +%s)-$$"
echo "self-test-$(date +%s)" | sudo tee "/var/lib/oh-my-acme/http01/.well-known/acme-challenge/$name"
curl -fsS "http://203.0.113.10/.well-known/acme-challenge/$name"
sudo rm -f "/var/lib/oh-my-acme/http01/.well-known/acme-challenge/$name"
```

返回内容一致即通；返回 404、301/302 或另一个站点页面说明 `server` / `root` 配置不对。

### 5. 首次签发与 HTTPS

首次部署前这台机器还没有证书文件，此时先不要配置 443 证书行，否则 `nginx -t` 会失败。

1. 在 Agent 列表点击「申请 IP 证书」，或从「新建证书」切换到 IP 证书并选择一台 Agent。在「公网 IP」中确认实际对外的 IPv4 或 IPv6 地址，不带协议、方括号、端口或 CIDR。选择 Let's Encrypt 目录，保存后到证书列表点击「签发」并确认目标。
2. 预发布（staging）证书也会自动下发，浏览器不信任它。只在未承载正式 HTTPS 流量的目标上试签。验证通过后，编辑同一条证书记录，改选生产 CA，保存并再次签发。已签发记录不能更换 IP 或目标 Agent。
3. 签发成功后 Agent 自动写入 `cert_dir/<公网IP>/`，默认即 `/opt/oh-my-acme-agent/certs/<公网IP>/` 下的 `fullchain.pem`、`privkey.pem` 等文件。
4. 此时再添加 443 配置并手动检查一次：

```nginx
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name 203.0.113.10;   # 替换为实际公网 IP

    ssl_certificate     /opt/oh-my-acme-agent/certs/203.0.113.10/fullchain.pem;
    ssl_certificate_key /opt/oh-my-acme-agent/certs/203.0.113.10/privkey.pem;
    # 其余站点配置按原样保留
}
```

以 IP 直接访问时客户端通常不发送 SNI，Nginx 会选择该监听地址:端口上的默认虚拟主机，因此证书必须配置在 IP 对应的 443 默认主机上。同一 `listen` 地址:端口只能有一个 `default_server`；如果已有站点占用，先合并配置或调整现有默认主机，避免与已有 HTTPS 站点冲突。

```bash
sudo nginx -t && sudo systemctl reload nginx
```

此后续期由 Server 自动发起，Agent 写入新证书后自行执行 `nginx -t` 并 reload，无需人工介入。证书目录按规范裸 IP 命名（IPv6 含冒号，在 Linux 文件名中合法），不要手工改名。

说明与限制：

- 纯 IP 证书不经过 DNS，本功能不需要也不使用 Cloudflare。
- ACME 的 IP 证书有效期较短（Let's Encrypt 当前约 160 小时，以 CA 实际签发为准），续期频率高于域名证书；Server 与 Agent 都需保持运行且版本支持 HTTP-01。
- 预发布（staging）CA 与生产环境的签发策略、速率限制不同：staging 证书不受浏览器信任，只用于验证 80 端口与 Webroot 全流程；确认后再切换生产 CA，并关注生产环境的续期频率与速率限制。
- 签发时只在证书表单的 IP 地址中填写实际对外公网地址；不要修改 Agent 管理/注册地址，它是主控 mTLS 连接地址，改动会导致 Agent 失联。
- 仅支持公网单播地址；内网、回环、链路本地、保留或文档地址不会被接受。
- 部署复用域名证书的校验：单个匹配的 `iPAddress` SAN、证书时间、私钥匹配、用途、链和扩展；失败会回滚并保留旧文件。
- 挑战只通过 80 端口的静态文件提供，控制端（默认 9123）保持私有，不要把 Agent 暴露到公网。

## Agent 来源限制

Agent 首次注册成功后会把实际连接到的 Server IP 记录为精确的
`allowed_server_cidrs`（IPv4 `/32`、IPv6 `/128`），并在 TLS 握手前拒绝其他来源。
旧版配置升级后会从 `server_url` 解析并持久化当前地址。Server 有多个出口地址时，
可在 Agent 的 `config.json` 中配置多个 IP 或 CIDR；Server IP 变更时需要先更新该列表并重启 Agent。

## Web UI 样式

部署运行、普通 `go build` 和 GitHub Release 都使用仓库中已提交的 `internal/server/web/static/app.css`，不需要 Node、npm、CDN 或在线字体。开发时，修改 Tailwind 源文件 `internal/server/web/styles/app.css` 或 `internal/server/web/templates/` 下的模板后，都应使用 Node 22 重新生成并检查 CSS 产物。Tailwind 会扫描模板内容，因此移动或删除模板中的内联脚本也可能改变生成结果；生成的 `app.css` 应与模板改动一同提交。

```bash
npm ci
npm run test-web    # 前端交互回归测试
make web-css        # 编译并覆盖已提交的 CSS
make web-css-check  # 确认已提交 CSS 与源文件一致，不修改工作区
```

`make build` 不会调用 npm。CI 中的 Web UI workflow 只检查 CSS 产物是否过期，release 工作流仍是纯 Go 构建。
两个 workflow 都只在发布 GitHub Release（含预发布）时触发，使用该 Release 的标签版本；普通提交、PR、仅推送标签及保存 Release 草稿均不会触发。构建完成后，安装包、安装脚本和校验文件会上传到已发布的 Release。

## 管理员登录记录

Web「设置」展示最近 50 次登录尝试（成功与失败合计），按最新优先排列，超过 50 条自动淘汰最早记录，重启后保留。记录包含用户名、UTC 登录时间、来源 IP、结果、设备 / 系统、浏览器版本、User-Agent 和 SHA-256 浏览器环境指纹；密码和会话令牌不写入记录。指纹由请求头与浏览器的语言、时区、屏幕、平台等环境信息生成，仅供辅助识别，可能变化或被伪造；禁用 JavaScript 时退回请求头指纹。

启用 Telegram Bot 并配置授权用户 ID 后，每次管理员登录成功都会异步向该私聊发送通知，包含用户名、UTC 时间、来源 IP、设备 / 系统、浏览器版本、浏览器指纹、User-Agent 及浏览器环境信息。通知只发送到已授权私聊，发送失败不影响登录；Bot 未运行或未配置授权用户时跳过。失败登录只写入记录，不发送通知。

反向代理部署时，在 Server 的 `config.json` 中设置 `trusted_proxies`（代理 IP 或 CIDR）。仅可信代理的 `X-Forwarded-For` / `X-Real-IP` 会用于来源识别；未配置时记录直连 IP。代理应覆盖客户端提交的转发头，或正确追加实际来源地址。

## Google Authenticator 两步验证

默认关闭。在 Web「设置 → 两步验证」中输入当前密码，使用 Google Authenticator 扫描二维码（或手动输入设置密钥，选择基于时间），再输入 6 位验证码确认启用。二维码在服务端本地生成；待确认绑定仅保留在当前会话中，10 分钟过期，重启后需重新开始。

启用后，Web 登录需同时提供密码和验证码。采用 SHA-1、6 位、30 秒周期的标准 TOTP，允许前后一个周期的时间误差；已使用的验证码不可重复使用，请保持服务器和手机时间同步。认证请求按来源限流；只有密码通过后的认证与两步验证操作才使用账户级额度，匿名错误请求不会消耗其他来源的账户级额度。来源计数器有固定容量和过期清理。

启用时显示 10 个一次性恢复码，请立即妥善保存；服务端只保存恢复码哈希，之后无法再次查看。丢失手机时可用密码和一个未使用的恢复码登录。关闭两步验证也需要当前密码及有效验证码或恢复码；需要换绑或更新恢复码时，可关闭后重新绑定。启用和关闭均会撤销其他 Web 会话。

TOTP 绑定密钥使用 AES-256-GCM 加密后保存在权限为 `0600` 的 `state.json` 中，每次加密使用新的随机 nonce，并校验认证标签。恢复码继续只保存哈希，防重放状态随账户持久保存。两步验证仅用于管理员 Web 登录。

### 配置绑定密钥加密

在现有 `/opt/oh-my-acme-server/config.json` 中添加 `two_factor_encryption_key`，格式为 **32 字节随机数据的标准 Base64 编码**。可使用 `openssl rand -base64 32` 生成一次，将结果填入现有配置文件的这个字段（保留其他字段）：

```json
{
  "two_factor_encryption_key": "这里填写生成的Base64密钥"
}
```

配置文件权限应为 `0600`。部署新版程序并修改配置后，执行 `sudo systemctl restart oh-my-acme-server` 即可。自定义安装目录时使用对应配置文件。密钥不会自动生成，也不会写入账户状态或日志。

同时兼容环境变量 `TWO_FACTOR_ENCRYPTION_KEY`：**非空环境变量优先于配置文件**，空值或未设置时使用配置文件。此前通过环境文件配置过密钥的部署可以继续使用；迁移到 `config.json` 时应复制同一个密钥，并移除旧环境变量以避免覆盖。

安装脚本生成的 systemd 服务也会读取可选的 `/opt/oh-my-acme-server/server.env`。需要使用环境变量的已有服务可通过 `sudo systemctl edit oh-my-acme-server` 添加 `[Service]` 下的 `EnvironmentFile=/opt/oh-my-acme-server/server.env`，环境文件内填写 `TWO_FACTOR_ENCRYPTION_KEY=生成的Base64密钥` 并设置权限 `0600`，然后执行 `sudo systemctl daemon-reload` 和 `sudo systemctl restart oh-my-acme-server`。只在交互终端中 `export` 不会传给 systemd 服务。

未绑定 2FA 时可以不配置加密密钥，但无法开始绑定。存在绑定密钥（包括本地备份）时，缺失、格式错误或无法解密的密钥会阻止启动；运行中解密失败也不会绕过验证。请备份并在重启、更新后保留同一个密钥，直接替换或丢失会导致已有绑定数据无法解密。

升级时，在启动监听和常规状态写入前，自动迁移 `state.json` 与 `state.json.backup` 内的旧版明文绑定密钥，保留原绑定、恢复码和防重放状态；迁移失败则停止启动。其他位置的历史备份不在迁移范围内。

## 安全修复与升级兼容

### Web 会话、来源与反向代理

所有管理员写操作均要求当前会话的 CSRF Token，包括普通表单、HTMX、退出登录、证书签发和部署、Agent 管理、设置和更新。页面会自动携带 Token；自动化客户端需先登录取得当前页面中的 Token，再通过表单正文的 `csrf` 或 `X-CSRF-Token` 请求头提交。URL 中的 Token 不被接受。退出、过期及会话轮换后，旧 Token 失效。

写请求同时检查 `Origin`，或在缺失时检查 `Referer`，要求协议、主机和端口同源；同站兄弟子域名也被拒绝。没有这两个头的非浏览器客户端仍须通过管理员会话和 CSRF 检查。登录及首次初始化不要求已有管理员会话，但同样拒绝明确的跨源请求。

TLS 在反向代理终止时，将代理的精确 IP 或 CIDR 填入现有 `trusted_proxies`。只有直连可信代理时，转发的协议、主机和来源才参与判断；代理必须覆盖客户端提供的 `X-Forwarded-Proto` / `X-Forwarded-Host`，并覆盖或正确追加来源 IP。推荐明确保留浏览器的 Host，禁止任意主机转发。示例（请替换为实际代理地址）：

```json
{
  "trusted_proxies": ["127.0.0.1/32", "::1/128"]
}
```

未配置代理信任时不接受客户端转发头。经可信代理识别为 HTTPS 的会话 Cookie 设置 `Secure`，同时保留 `HttpOnly` 和 `SameSite=Strict`。上线后如遇 403，请检查代理的 Host/协议配置，并刷新页面取得当前会话 Token，不要关闭来源或 CSRF 检查。

改变 Telegram Bot Token、授权用户或启用状态时，需要重新输入当前管理员密码；已启用 2FA 时还需要未消费的验证码或恢复码。没有启用 2FA 的账户可使用当前密码完成验证。普通设置更新不要求额外启用 2FA。

Web、控制端和 Agent 均限制请求体读取时间；认证表单在取得认证锁之前完成限长读取。读取超时与证书部署、软件更新的业务超时分开，不以短的统一响应超时中断这些长操作。

### 注册、指纹与身份保存

兼容旧参数 `-ca-fingerprint` 和 `ca_fingerprint`，其真实语义是 **主控控制端 TLS 叶证书的 SHA-256 指纹**，不是 CA 指纹。支持十六进制大小写、可选的 `SHA256:` 前缀及按字节冒号分隔格式。只比较 TLS 握手使用的第一张证书；附加证书不能建立信任。非空无效值立即失败，不降级跳过校验。

首次安装仍要求指纹。手动配置确需省略指纹时，只允许系统信任根和主机名校验均成功的 HTTPS；内部自签主控仍须提供正确指纹。注册 URL 必须是 HTTPS，固定端点拒绝所有重定向。主控叶证书被替换后，应重新生成安装命令；已注册 Agent 不会因此自动重新注册。

注册响应必须通过证书、CSR、本地私钥、签发 CA、有效期和 TLS 服务端用途校验，然后才保存身份。身份文件与清除一次性 Token 的配置保存作为一次可回滚的操作；提交失败时恢复已有身份和原配置，恢复失败则保留私有备份并报告其路径。若提交已全部完成、仅清理旧备份失败，Agent 会明确记录清理警告并使用完整的新身份，不重试已消费的 Token。并发消费同一注册 Token 只有一个请求可以成功，磁盘写入失败不会在内存中留下已消费状态。首次管理员初始化也在状态锁内检查并消费一次性 Token。

此次升级不改变已注册 Agent 的配置格式，不要求批量重新注册，不自动重新信任网络端点。原有 `allowed_server_cidrs` 的地址迁移规则继续适用。

完整生效需要更新主控和 Agent 的二进制。文件事务处理运行中的 I/O 失败与回滚；多文件替换并非跨文件的断电原子事务，主机断电或强制终止后应检查保留的备份与活动文件，恢复确认前不要手动 reload。

### 网站证书部署与 Nginx

Agent 在写文件前验证实际 `fullchain.pem` 的全部证书、叶证书与 `cert.pem` 的一致性、私钥、SAN、签名关系和非空 `ca.pem` 的一致性。保留私有 CA 和省略根证书的链，不强制某一家公共 CA；网站证书链与内部 mTLS CA 是两个不同用途的信任域。

部署按 Agent 串行执行：暂存全部文件、保存旧文件、替换、执行固定的 `nginx -t`，成功后才 reload。普通证书更新不执行 restart。校验或应用失败时恢复旧文件；应用失败或超时时另用独立的恢复操作验证旧配置并尝试恢复 reload，分别报告原始错误、文件回滚错误和服务恢复错误。无法确认恢复成功时仍返回失败；不要删除用于恢复的备份。

安装服务保留 `ProtectSystem=full`、`ProtectHome=true` 和 `PrivateTmp=true`。`ProtectSystem=full` 使 `/etc` 等只读，不阻止读取标准 `/opt` 安装中的证书；但 `nginx -t` 会打开配置引用的文件，隐藏的 home 路径、隔离的 `/tmp` 路径、不可写的自定义日志路径均可能使其失败。自定义部署需由管理员针对实际引用路径设置最小范围的读取/绑定或日志写入权限，或将引用文件移入可访问的固定目录；失败时应保留校验并拒绝部署，不全面关闭沙箱。此次仅以官方语义、代码及模拟执行验证这些分支，没有操作真实 Nginx 或 systemd。参见 [Nginx 参数说明](https://nginx.org/en/docs/switches.html) 和 [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)。

### 安装脚本与本地数据

生成的 Agent 安装命令先通过 sudo 进入 root 上下文，再创建随机的私有临时目录，下载、核对 Release 中安装脚本的 SHA-256 并执行。临时文件不经过可由其他用户写入的固定路径，下载或校验失败会终止，退出及信号路径会清理。正式版固定脚本和二进制版本；开发版仍使用 main/latest，脚本通过 HTTPS 获取。安装命令选择本 Server 分发时，引导脚本改用 `curl --pinnedpubkey` 固定控制端 TLS 公钥并从控制端口下载；Agent 更新以 Server 在独占 ClientAuth 身份的 mTLS 请求中给出的归档 SHA-256 做端到端校验，内部 CA 仅用于传输信任。摘要与安装包仍来自同一 Release，不包含独立数字签名。安装脚本设置 `umask 077`，配置内的名称、路径、URL、Token 使用 JSON 转义，不作为 Shell 代码执行。

Cloudflare / Telegram Token 仍按现有单用户、受保护主机的威胁模型明文保存在 `state.json`，网站私钥和账户密钥也以文件保存；状态、备份和私钥使用 `0600`，新建数据目录使用 `0700`。保护安装目录及历史备份，避免将配置、命令中的注册 Token 或私钥提交到仓库或集中日志。2FA 密钥加密不等于上述凭据已加密；也不能抵御能读取配置和进程的 root 或主机失陷。

主控当前验证 Agent 的内部 CA 签名和 IP SAN，Agent 验证主控客户端 CA 并使用来源 IP 白名单；尚无逐 Agent 证书/公钥固定及完整的证书撤销机制。删除 Agent 记录不等于吊销其证书。本次不静默固定首次连接中见到的身份，避免将现有端点冒充固化或使旧 Agent 批量失联；进一步实现需设计可信迁移和撤销流程。

更新器及安装流程的 SHA-256 文件和软件包来自同一 GitHub Release，只能检验一致性，**没有独立数字签名验证**，无法独立抵御 Release 发布账户被攻陷。主控对 Agent 的证书推送、更新和健康检查禁止跟随重定向，并限制响应大小。

来源限流与密码计算并发上限用于限制单一来源及资源消耗，不保证阻止分布式来源持续占满认证计算额度；账户级 OTP 限流仅在密码正确后生效，以免匿名错误密码直接锁住管理员。
