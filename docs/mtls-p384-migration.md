# mTLS 身份迁移到 P-384

1. 先升级 Server。启动时会继续使用原有 `ca.crt` 和 `ca.key`。在已有 P-256 PKI 的部署中，Server 把新的控制端和推送端身份一起发布到 PKI 目录的 `identities-p384/`。原有的 `server.crt`、`server.key`、`server-client.crt` 和 `server-client.key` 保留，可用来回退。新部署的 CA 和两套 Server 叶证书均使用 P-384。
2. Server 切换后，重新生成尚未执行的短期 Agent 安装命令，再执行新命令。旧命令中的 `-ca-fingerprint` 固定的是旧控制端叶证书的 SHA-256 指纹。叶证书切换后，旧命令会在 TLS 握手时拒绝新指纹，注册 Token 尚未发送。重新生成命令时使用 Server 当前指纹和新的短期 Token。
3. 通过现有发布校验和 Agent 自更新流程分批升级已注册 Agent。旧版和新版 Agent 可以同时接受同一 CA 下的 Server 推送身份。旧版 Agent 保持原有 P-256 叶证书。新版 Agent 设置 `/v1/health` 的可选 `identity_curve` 字段，Server 每五分钟扫描一次已登记的 Agent，启动后也会扫描一次。Agent ID、部署文件和服务端登记在升级过程中沿用原值。

## 确认迁移

Server 通过现有推送 mTLS 通道确认 Agent ID 和旧叶证书，核对旧 SAN 为登记时的来源 IP，再调用 `POST /v1/identity/rotate`。Agent 本地生成 P-384 私钥和只包含公钥的 CSR。Server 从旧叶证书复制主题及 SAN，签发仅用于 ServerAuth 的新叶证书。随后用新的 TLS 连接确认 Agent 已呈现该证书，再按需更新登记中的 `cert_expires_at`。

- `identity_curve: "P-384"` 表示新版 Agent 当前选择 P-384 叶证书。Server 的 `confirmed rotated agent mTLS identity` 日志表示一次完整的新连接已确认该证书。旧 Agent 的健康响应省略此字段。路由返回 404 或 405 时，Server 会留待后续检查。
- 在 P-256 根仍受信任时，新叶证书公钥为 P-384，证书仍由原 P-256 CA 使用 ECDSA/SHA-256 签名。P-384 根签发的证书使用 ECDSA/SHA-384。根的现有到期日期限制新叶的有效期。[Go X.509 文档](https://pkg.go.dev/crypto/x509#CreateCertificate)
- 安装命令固定使用叶证书的 SHA-256 指纹。TLS 密钥交换组和密码套件沿用 Go 的安全默认值。可在证书详情中分别查看叶公钥曲线和签名算法。[Go TLS 配置文档](https://pkg.go.dev/crypto/tls#Config)

## 断网、特殊身份与回退

- Server 首次初始化或补齐缺失的叶证书时，从 PKI 同目录的临时文件发布完整私钥，再发布与之匹配的证书。进程在两步之间中断时，可以沿用有效的孤立私钥。发现已有服务器身份材料却缺少 CA 证书时，从备份恢复原 CA。现有证书与私钥不匹配时，修复原文件后再启动。
- 未上线、正在更新、未开放迁移路由或轮换失败的 Agent 可在后续维护扫描重试。失效的挑战需要重新申请。成功写入前，Agent 持续使用原身份处理证书部署。已写入但确认请求丢失时，下次扫描可从新 TLS 连接看到当前身份。
- 自动轮换适用于有效的项目 P-256 Agent 证书，其唯一 SAN 为登记 IP。已有自定义 SAN、多 SAN、手动登记主机名或失效的身份需要运维核对后单独处理。原 P-256 根会保留到期前的信任，根的轮换需要另行安排。
- Agent 将匹配的新证书和私钥以权限 `0600` 一起保存在 `<cert_file>.p384-<原叶证书的 DER SHA-256>.pem`，新 TLS 连接随即采用该文件中的身份。重启时验证失败会回退到原始证书和私钥。需要持续回退时，可以停掉 Agent，移走该文件并启动上一个已验证的 Agent 版本。若继续运行新版，下一次 Server 维护扫描可能再次迁移。
- 现有 PKI 的 Server 回退使用上一版已验证的 Server 二进制，由它读取原始控制端和推送端文件。保留 `identities-p384/` 可让后续升级复用已生成的身份。若新版启动发现该目录不完整或证书校验失败，会记录警告并使用原始身份。回退改变当前控制端叶证书时，用回退后运行的 Server 重新生成未使用的安装命令。
