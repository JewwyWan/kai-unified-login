# KAI Unified Login

KAI 统一账号与异机站点接入系统。Realm 全局登录提供两种同等效力的方式：已有 Passkey 可直接进入，
已有密码 credential 时可使用邮箱或用户名 + 密码直接进入；新注册账号会立即具备密码路径。公司成员或访客只注册一个
KAI Account，即可登录不同的 `*.kai.com` 网站；每个网站仍使用独立 OIDC
Client、独立 Secret 和 Host-only Cookie。

Realm 全局 Browser Flow 绑定 Passkey/密码双路径；所有现有和未来 Client 默认继承，
业务 Client 不使用特殊 Browser Flow Override。

## 在线入口

- 接入指导：<https://log.kai.com/>
- 统一身份中心：<https://id.kai.com/>
- 站长与 Founder 管理后台：<https://id.kai.com/kai-enroll/manage>
- OIDC Discovery：<https://id.kai.com/realms/kai/.well-known/openid-configuration>

## 目录

```text
.
├─ guide/                 # “填写信息→复制 AI 提示词→部署”的单页指导
├─ login-kit/             # 部署在每个目标服务器的 OIDC 登录网关与 CLI
│  └─ bin/
│     ├─ kai-enroll       # 发起/领取异机一次性接入配置
│     └─ kai-site         # 安装 Gateway 或生成 Native OIDC 配置
├─ enrollment-service/    # HTTPS 域名验证、Client Registration、管理与统计
├─ identity-platform/     # Keycloak、PostgreSQL、Realm 模板与反向代理配置
└─ docs/
   ├─ architecture.md
   ├─ acceptance.md
   └─ realm-simple-auth-runbook.md
```

## 最短接入流程

### 手搓站

目标服务器安装 Login Kit 后运行：

```bash
sudo /opt/kai-login-kit/bin/kai-enroll request gateway my-site https://my-site.kai.com site-owner
```

命令返回与本次请求绑定的 `VERIFICATION_PATH` 和 `VERIFICATION_TOKEN`。Agent 在目标域名的 HTTPS Nginx 临时发布精确证明后直接运行：

```bash
sudo /opt/kai-login-kit/bin/kai-enroll complete gateway REQUEST_ID http://127.0.0.1:3000 8190
```

Login Kit 会为 loopback 源站建立 Docker 内部中继，并从网关容器内预检源站；预检通过后才可把该域名的 Nginx 流量转到生成的本机网关。
中央会拒绝任一非公网 DNS 地址、TLS 主机名不匹配、重定向、超时、超大响应和内容不一致；验证通过后自动开通，无需人工审批。完成后必须删除临时证明。

### New API 站

先根据实际版本核对 OIDC 回调路径，再运行：

```bash
sudo /opt/kai-login-kit/bin/kai-enroll request native my-new-api https://api.kai.com /api/oauth/oidc site-owner
sudo /opt/kai-login-kit/bin/kai-enroll complete native REQUEST_ID
```

目标机从权限为 `0600` 的 `oidc.env` 读取配置并写入 New API。不要给
`/v1/*` 增加浏览器 302 网关，以免破坏已有 API Token。

## 安全设计

- 目标服务器不持有 Keycloak 管理员凭据。
- 领取 Token 在目标机生成，中央只保存 SHA-256 摘要。
- Client Secret 使用 AES-256-GCM 暂存，只能领取一次。
- Secret、密码、TOTP 动态码、恢复码、Passkey、Cookie 和完整 Token 不进入网页、聊天、Git 或公开日志。
- 普通用户登录不得强制配置 TOTP、恢复码、Authenticator App 或 Passkey；新用户注册只强制邮箱和符合策略的密码，邮箱作为新账号标识，Passkey 登记始终可跳过。
- 历史 Passkey-only 用户不会被阻断登录或被写入未知密码；应在仍可使用 Passkey 时，从 KAI Account 的“Signing in”页面自愿设置自己的密码，再把密码作为异机备用路径。
- 所有业务 Client 默认继承 Realm 全局双路径，无需额外开通密码登录。SMTP、强制邮箱验证与邮件找回密码已在 Realm 全局启用；业务站不得另存 KAI 密码或自行实现一套重置流程。
- 每站独立 Client、精确回调地址和 Host-only Cookie。
- 默认关闭 implicit、direct grant、service account、device grant 和 CIBA。
- 新用户始终是普通用户；`admin` 必须由管理员单独授予。
- 站长身份首次以可信 `iss + sub` 绑定用户名；普通站长只能看到自己名下站点。
- Gateway 以匿名 `SHA-256(iss + sub)` 键上报真实登录事件；每站独立上报 Token，中央只保存哈希。
- 未接入统计的 Native/历史站点显示“统计未配置”，不会显示伪造的零值。

## 版本、部署与回滚

- Enrollment Service：`1.2.0`
- Login Kit / Gateway：`1.3.6`
- Identity Platform：首期可恢复配置快照

部署前备份中央服务目录、Login Kit、引导页、Nginx 站点配置和数据库。升级后依次验证 Compose 健康、数据库迁移、公开路径、登录回跳、管理权限和匿名统计。

回滚时恢复部署前目录与 Nginx 配置，并用原 Compose 文件重建旧镜像；数据库新增表和列向后兼容旧服务，默认保留以避免丢失站点归属及统计。准确的生产备份目录应记录在每次部署日志中。

## 测试

```bash
npm ci --prefix login-kit
npm test --prefix login-kit
npm run check --prefix login-kit

npm ci --prefix enrollment-service
npm test --prefix enrollment-service
node --check enrollment-service/server.js

# 提供本机环境变量并先渲染模板后，再验证生成物：
node identity-platform/scripts/render-realm.mjs
node identity-platform/scripts/validate-realm.mjs \
  identity-platform/build/realm/kai-realm.json
```

生产部署前还应按
[验收清单](docs/acceptance.md) 使用真实设备分别完成 Passkey 与邮箱/用户名 + 密码两条直达登录路径的注册、登录、回跳和退出验收，并确认两条路径之后都没有额外的凭据配置页面。

## Secret 管理

仓库只保留 `*.env.example`。生产文件必须在服务器本机生成，并保持 `0600`：

- `enrollment-service/secrets.env`
- `enrollment-service/gateway.env`
- `/var/lib/kai-login/**/oidc.env`
- `/var/lib/kai-login/**/secrets.env`

`identity-platform/keycloak/import/*.rendered.json` 也属于本机生成物，可能包含真实 Client Secret，必须保持在 Git 之外。仓库只提交带占位符的 Realm 模板。

中央 Initial Access Token 默认有效 30 天、最多创建 100 个 Client，可在中央
服务器运行 `enrollment-service/rotate-initial-access-token.sh` 轮换。

## 历史归档

主分支保留 2026-07-31 起的真实开发提交，不做覆盖式重写。服务器遗留的 Login Kit `1.0.0`–`1.3.0` 发布包经过 SHA-256 校验后，按版本重建在 `archive/login-kit-history` 分支，并以 `login-kit-v*` 标签定位。该归档分支用于恢复旧版本，不应直接合并回主分支。
