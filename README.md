# KAI Unified Login

KAI 统一账号、Passkey 登录和异机站点接入系统。公司成员或访客只注册一个
KAI Account，即可登录不同的 `*.kai.com` 网站；每个网站仍使用独立 OIDC
Client、独立 Secret 和 Host-only Cookie。

## 在线入口

- 接入指导：<https://log.kai.com/>
- 统一身份中心：<https://id.kai.com/>
- 管理员全局接入列表：<https://id.kai.com/kai-enroll/>
- OIDC Discovery：<https://id.kai.com/realms/kai/.well-known/openid-configuration>

## 目录

```text
.
├─ guide/                 # “填写信息→复制 AI 提示词→部署”的单页指导
├─ login-kit/             # 部署在每个目标服务器的 OIDC 登录网关与 CLI
│  └─ bin/
│     ├─ kai-enroll       # 发起/领取异机一次性接入配置
│     └─ kai-site         # 安装 Gateway 或生成 Native OIDC 配置
├─ enrollment-service/    # 中央审批、Client Registration 与一次性 Secret 交付
└─ docs/
   ├─ architecture.md
   └─ acceptance.md
```

## 最短接入流程

### 手搓站

目标服务器安装 Login Kit 后运行：

```bash
sudo /opt/kai-login-kit/bin/kai-enroll request gateway my-site https://my-site.kai.com
```

申请会自动进入 KAI 管理员审批中心。命令同时返回一个不含 Secret 的
`STATUS_URL`，申请人无需登录即可查看
“已提交申请 → 已审核 → 已通过”，但不能在状态页执行审批。

接入者不能自行审批；管理员核对域名和服务器归属并批准后：

```bash
sudo /opt/kai-login-kit/bin/kai-enroll complete gateway REQUEST_ID http://127.0.0.1:3000 8190
```

Login Kit 会为 loopback 源站建立 Docker 内部中继，并从网关容器内预检源站；预检通过后才可把该域名的 Nginx 流量转到生成的本机网关。

### New API 站

先根据实际版本核对 OIDC 回调路径，再运行：

```bash
sudo /opt/kai-login-kit/bin/kai-enroll request native my-new-api https://api.kai.com /api/oauth/oidc
sudo /opt/kai-login-kit/bin/kai-enroll complete native REQUEST_ID
```

目标机从权限为 `0600` 的 `oidc.env` 读取配置并写入 New API。不要给
`/v1/*` 增加浏览器 302 网关，以免破坏已有 API Token。

## 安全设计

- 目标服务器不持有 Keycloak 管理员凭据。
- 领取 Token 在目标机生成，中央只保存 SHA-256 摘要。
- Client Secret 使用 AES-256-GCM 暂存，只能领取一次。
- Secret、密码、Cookie 和完整 Token 不进入网页、聊天、Git 或公开日志。
- 每站独立 Client、精确回调地址和 Host-only Cookie。
- 默认关闭 implicit、direct grant、service account、device grant 和 CIBA。
- 新用户始终是普通用户；`admin` 必须由管理员单独授予。

## 测试

```bash
npm ci --prefix login-kit
npm test --prefix login-kit
npm run check --prefix login-kit

npm ci --prefix enrollment-service
npm test --prefix enrollment-service
node --check enrollment-service/server.js
```

当前自动化测试共 21 项。生产部署前还应按
[验收清单](docs/acceptance.md) 使用真实设备完成一次新游客 Passkey 注册。

## Secret 管理

仓库只保留 `*.env.example`。生产文件必须在服务器本机生成，并保持 `0600`：

- `enrollment-service/secrets.env`
- `enrollment-service/gateway.env`
- `/var/lib/kai-login/**/oidc.env`
- `/var/lib/kai-login/**/secrets.env`

中央 Initial Access Token 默认有效 30 天、最多创建 100 个 Client，可在中央
服务器运行 `enrollment-service/rotate-initial-access-token.sh` 轮换。
