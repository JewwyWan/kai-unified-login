# KAI Enrollment Service

中央异机接入代理。目标服务器无需 Keycloak SSH 权限，也不会在网页、提示词或聊天中收到 Client Secret。

## 正常接入流程

1. 目标服务器生成 256-bit 随机领取凭据，只把 SHA-256 摘要提交到中央。
2. 中央返回与请求、站点 origin 和领取摘要绑定的临时 HTTPS 域名证明。
3. 目标服务器在 `/.well-known/kai-enroll/<requestId>` 发布精确证明，并调用 `verify`。
4. 中央解析全部 DNS 地址，拒绝任一非公网地址，用固定 IP、原域名 Host/SNI 和显式证书主机名校验拉取证明；不跟随重定向，并限制超时与响应体。
5. 证明完全匹配后自动创建独立 Keycloak Client，并生成一次性配置；无需 founder 人工审批。
6. Client Secret 使用 AES-256-GCM 暂存；目标服务器凭原始领取凭据仅可领取一次。
7. 领取后中央删除可交付的 Secret，目标服务器写入 `0600` 配置并删除临时 bundle 和域名证明。

旧 `pending` 人工审批路由仅用于历史请求的应急兼容，不属于正常 UI 或新请求流程。

## 安全边界

- 只接受纯 `https://*.kai.com` origin。
- `id.kai.com` 不允许作为被接入站点。
- 网关模式回调固定为 `/auth/callback`。
- implicit、direct grant、service account、device grant 和 CIBA 默认关闭。
- 公开接口只能创建验证请求、凭本机高熵 Token 验证/领取，以及使用每站独立 Bearer Token 上报匿名登录事件。
- 公开状态接口只返回最小化进度数据；跨域读取仅允许 `https://log.kai.com`，不会返回 Client Secret、领取凭据或审批能力。
- 正常流程不开放审批；旧审批兼容路由和管理后台的 founder 操作都必须具有 `kai-enroll` Client 的显式 `admin` 角色，状态变更表单还需请求绑定的 HMAC CSRF Token。
- Initial Access Token 只保存在 `secrets.env`，设置有效期和 Client 创建数量。
- Registration Access Token 加密保存，用于失败回滚；不发送给目标服务器。
- 站长首次进入管理后台时用可信 `iss + sub` 绑定预登记用户名；普通站长只能看到自己名下站点。
- 网关只上报 `SHA-256(iss + 分隔符 + sub)` 匿名键。每站使用独立上报 Token，中央只存 Token 哈希。
- Native OIDC 尚未配置服务器端上报时明确返回/显示“统计未配置”，不使用假 `0`。

## 管理后台与统计

- 页面：<https://id.kai.com/kai-enroll/manage>
- JSON：`GET /kai-enroll/api/manage/summary`
- 单站用户记录：`GET /kai-enroll/manage/sites/<client-id>`
- 单站用户 JSON：`GET /kai-enroll/api/manage/sites/<client-id>/members`
- 登录事件：`POST /kai-enroll/api/sites/<client-id>/login-events`

Founder 可查看全部站点、站长和每站用户活动，暂停站长的管理台权限并转移站点；暂停站长不会中断其网站的普通用户登录。普通站长只看到自己名下站点。单站用户记录只展示站内匿名成员编号、首次接入、最近登录和登录次数；“首次接入”不是 Keycloak 全局注册时间。管理台不提供删除中央 KAI 用户的能力。

## 部署

生产 Secret 不进入 Git：

```bash
cp gateway.env.example gateway.env
cp secrets.env.example secrets.env
chmod 600 gateway.env secrets.env
docker compose build broker
docker compose up -d
```

在 `id.kai.com` 的 Nginx `server` 中加入 `nginx-location.conf` 的 `location`，测试配置后 reload。

服务器首次部署也可直接运行：

```bash
sudo ./deploy-server.sh
```

脚本会在服务器本机生成数据库密钥、会话密钥和加密主密钥，从受保护的
`kai-enroll/oidc.env` 读取 OIDC Secret，并创建一个有效期 30 天、最多注册
100 个 Client 的 Initial Access Token。所有敏感值只写入权限为 `0600` 的
`secrets.env`，不会输出到终端。
