# KAI Enrollment Service

中央异机接入代理。目标服务器无需 Keycloak SSH 权限，也不会在网页、提示词或聊天中收到 Client Secret。

## 流程

1. 目标服务器生成 256-bit 随机领取凭据，只把 SHA-256 摘要提交到中央。
2. 中央返回不含秘密的管理员审批 URL 和申请人只读状态 URL。
3. KAI 管理员在统一审批中心核对目标域名和服务器归属后批准；接入申请人不能自行审批。
4. 服务使用受次数和有效期限制的 Keycloak Initial Access Token 创建精确 OIDC Client。
5. Client Secret 使用 AES-256-GCM 暂存；目标服务器凭原始领取凭据仅可领取一次。
6. 领取后中央删除可交付的 Secret，目标服务器写入 `0600` 配置并删除临时 bundle。

## 安全边界

- 只接受纯 `https://*.kai.com` origin。
- `id.kai.com` 不允许作为被接入站点。
- 网关模式回调固定为 `/auth/callback`。
- implicit、direct grant、service account、device grant 和 CIBA 默认关闭。
- 公开接口只能创建待审批请求和凭本机高熵 Token 领取，不能审批。
- 公开状态接口只返回最小化进度数据；跨域读取仅允许 `https://log.kai.com`，不会返回 Client Secret、领取凭据或审批能力。
- 单请求审批和全局列表都必须具有 `kai-enroll` Client 的 `admin` 角色；审批表单还必须携带请求绑定的 HMAC CSRF Token。
- Initial Access Token 只保存在 `secrets.env`，设置有效期和 Client 创建数量。
- Registration Access Token 加密保存，用于失败回滚；不发送给目标服务器。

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
