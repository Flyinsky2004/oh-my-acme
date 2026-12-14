# ACME IP 证书配置指南（oh-my-acme + Nginx HTTP-01）

> 自包含配置包：本目录的 `install-acme-http01.sh` 与 `nginx/` 模板可直接拷到目标服务器使用。文中所有主机相关值均为占位符，已脱敏。

## 适用场景

- 使用自建 oh-my-acme 主控 + Agent，为服务器公网 IP 签发 Let's Encrypt 证书。
- 证书用于 Nginx 443 TLS（Web 应用、面板、API 等）。
- 仅使用 HTTP-01：CA 通过 `http://<SERVER_IP>/.well-known/acme-challenge/<token>` 读取挑战文件。

## 架构与职责

```text
ACME 主控 --mTLS 9123--> 本机 Agent --写文件--> <WEBROOT>/.well-known/acme-challenge/<token>
     └──────────────── CA 验证 HTTP-01（80 端口） ────────────────┘
```

- 主控负责 ACME 订单、证书签发与部署；Agent 只负责落盘挑战文件、接收并部署证书。
- Agent 不监听 80；80 上的 Nginx 负责把 webroot 暴露给 CA。
- Agent 管理端口 9123 只允许主控来源访问，不要对公网开放。

## 前置条件

- 目标机已安装并注册 Agent（`/opt/oh-my-acme-agent/config.json`，服务 active）。
- 80 端口公网可达：云安全组与主机防火墙（nftables/iptables）都要放行。
- 80 端口的 server 级不要做 301/302 跳转，否则挑战请求会被带走。
- 443 按业务需要放行；证书签发本身只依赖 80。

## 1. Agent 侧配置

```bash
install -d -o root -g root -m 0755 /var/lib/oh-my-acme/http01
```

编辑 `/opt/oh-my-acme-agent/config.json`，保留其余字段，加入：

```json
{
  "http01_webroot": "/var/lib/oh-my-acme/http01"
}
```

然后：

```bash
chmod 600 /opt/oh-my-acme-agent/config.json
systemctl restart oh-my-acme-agent
journalctl -u oh-my-acme-agent -b --no-pager | grep -i http01
```

路径约束：必须是已存在的绝对路径；不能有尾随斜杠、`..` 或双斜杠；不能是符号链接；组和其他用户不可写（0755 可以，0775/0777 不行）。

日志出现 `http01_webroot is invalid; HTTP-01 challenge support is disabled` 时，按提示的 reason 修正。

再检查固定两级目录是否存在冲突：

```bash
find /var/lib/oh-my-acme/http01 -maxdepth 3 -printf '%M %u:%g %p\n'
```

`.well-known` 与 `.well-known/acme-challenge` 必须是普通目录且组/其他不可写；如果被建成文件、符号链接，或权限是 0775/0777，Agent 会返回 409。确认无用后删除异常项，Agent 会重新创建。

## 2. Nginx 配置

Nginx 按 `Host` 选择 server 块、不按路径，因此分两种形态。

### 形态 A：独立 drop-in（裸 IP 不承载内容时）

```bash
./install-acme-http01.sh <SERVER_IP>

# 自定义 webroot 时（必须与 Agent 配置一致）：
WEBROOT=/custom/webroot ./install-acme-http01.sh <SERVER_IP>
```

脚本行为：

- 创建/校正 `WEBROOT` 与 `.well-known/acme-challenge`（0755 root:root）；
- 按本机布局写入 `sites-available` + `sites-enabled` 软链（或 `conf.d`）；
- 变更前备份到 `/var/backups/acme-http01-nginx-<UTC>`；
- `nginx -t` 失败自动回滚；成功后 reload；
- 用 `Host: <SERVER_IP>` 自测挑战路径，失败自动回滚；
- 默认从 Agent 配置读取 `http01_webroot` 作为站点 root。

模板见 `nginx/acme-http01-site.conf.template`。**限制**：独立块用 `server_name <SERVER_IP>` 精确匹配该 IP，会接管该 IP 的全部 80 请求；除挑战路径外一律 404。只适合裸 IP 不提供业务内容的 Agent 机器。

### 形态 B：合并进现有 server 块（裸 IP 承载内容时）

把 `nginx/acme-http01-location.conf` 的内容加入承接该 IP 的 80 端口 server 块：

```nginx
location ^~ /.well-known/acme-challenge/ {
    root /var/lib/oh-my-acme/http01;
    default_type text/plain;
    try_files $uri =404;
}
```

要点：

- `^~` 保证优先于 `location /` 的反代，挑战请求不会被应用吞掉；
- 不要在 server 级别对 80 做 301/302 跳 HTTPS；需要跳转就放在 `location /`；
- 已有其他 default_server 时，确认实际承接该 IP 的 server 块，不要重复声明 `default_server`；
- 修改后 `nginx -t && systemctl reload nginx`，不要重启防火墙。

## 3. 签发与部署

- 在主控 Web 端为 IP 证书选择目标 Agent 并签发；失败任务可直接重试。
- 证书落盘：`/opt/oh-my-acme-agent/certs/<SERVER_IP>/`

```text
fullchain.pem   # 业务证书链
privkey.pem     # 私钥（600）
cert.pem        # 叶子证书
ca.pem          # CA 链
```

- Nginx 直接引用 live 路径：

```nginx
ssl_certificate     /opt/oh-my-acme-agent/certs/<SERVER_IP>/fullchain.pem;
ssl_certificate_key /opt/oh-my-acme-agent/certs/<SERVER_IP>/privkey.pem;
```

- Let's Encrypt 的 IP 证书为短周期证书（约 6 天）。续期由主控每日检查、Agent 重新部署证书文件并校验/reload Nginx；不要复制证书到其他路径，否则续期后仍会使用旧文件。

## 4. 验证

本机：

```bash
# 挑战路径（Host 必须是对应 IP）
curl -sS -H 'Host: <SERVER_IP>' http://127.0.0.1/.well-known/acme-challenge/<token>

# HTTPS 与证书校验
curl -sS --resolve <SERVER_IP>:443:127.0.0.1 -o /dev/null \
  -w '%{http_code} %{http_version} %{ssl_verify_result}\n' https://<SERVER_IP>/
```

公网（从另一台机器执行；不要用本机代理/TUN 的结果判断）：

```bash
curl -sS http://<SERVER_IP>/.well-known/acme-challenge/<token>
curl -sS -o /dev/null -w '%{http_code}\n' https://<SERVER_IP>/

openssl s_client -connect <SERVER_IP>:443 -servername <SERVER_IP> </dev/null 2>/dev/null \
  | openssl x509 -noout -dates -ext subjectAltName
```

注意：`systemctl reload nginx` 后旧 worker 可能短暂接新连接，立即验证可能命中旧配置；等 1–2 秒或确认 worker 已更换后复测。

## 5. 故障排查

| 现象 | 常见原因 | 处理 |
| --- | --- | --- |
| Agent 返回 409 / `http-01 cleanup failed` | `http01_webroot` 未配置；目录被建成文件/符号链接；权限 0775/0777 | 检查 config、journal 与 `find` 权限；删除异常项后重试 |
| CA 验证失败 | 80 被安全组/防火墙拦截；server 级跳转；挑战路径被反代 | 逐项检查安全组、nftables、跳转位置与 `^~` location |
| 挑战路径 404 | 独立块 server_name 不匹配；webroot 路径不一致 | 用 `Host: <SERVER_IP>` 本地复测；确认 Agent 与 Nginx 的 webroot 相同 |
| HTTPS 仍是旧证书 | Nginx 引用副本而非 live 路径；未 reload | 改为引用 `/opt/oh-my-acme-agent/certs/<SERVER_IP>/` 并 reload |
| 9123 外部不可达 | 防火墙只放行主控来源 | 这是预期行为，不要为了调试对公网开放 |

## 6. 目录内容

```text
config-docs/acme-http01-ip-cert/
├── README.md                         # 本指南
├── install-acme-http01.sh            # 独立 drop-in 安装脚本（幂等）
└── nginx/
    ├── acme-http01-site.conf.template # 独立 server 块模板（__SERVER_IP__ / __WEBROOT__）
    └── acme-http01-location.conf      # 合并用 location snippet
```

## 7. 安全注意

- 私钥保持 `600`、证书目录 `700`；不要把私钥、Agent 身份材料或 `config.json` 提交到版本库或贴到聊天。
- 独立 drop-in 仅用于专用 Agent 机器；业务与裸 IP 绑定的主机使用形态 B，避免接管 IP 后业务 404。
- 9123 只允许主控来源；证书链与续期全部走主控/Agent，不要在目标机另跑 ACME 客户端。
