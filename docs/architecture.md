# 架构

## 组件

```mermaid
flowchart LR
  Owner["站点维护者 / AI"] -->|"request + 领取摘要"| Broker["中央 Enrollment Service"]
  Owner -->|"只读 STATUS_URL"| Status["log.kai.com 申请状态"]
  Status -->|"最小化状态查询"| Broker
  Admin["KAI 管理员"] -->|"统一审批中心"| Gateway["kai-enroll 登录网关"]
  Gateway --> Broker
  Broker -->|"受限 Initial Access Token"| Keycloak["KAI Keycloak"]
  Broker -->|"一次性加密 Client 配置"| Owner
  Visitor["公司成员 / 新访客"] -->|"OIDC + Passkey"| Keycloak
  Keycloak -->|"Authorization Code + PKCE"| Site["目标 *.kai.com 网站"]
```

## 异机接入状态机

1. 目标机生成 256-bit `claimToken`，只提交其 SHA-256 摘要。
2. 中央创建 2 小时有效的 `pending` 请求，返回不含秘密的请求编号、管理员审批 URL 和申请人状态 URL。
3. KAI 管理员在统一审批中心核对站点、模式、回调和服务器归属后批准；接入申请人不能自行审批。
4. 中央用受次数与时间限制的 Initial Access Token 创建 OIDC Client。
5. Client Secret 加密暂存；目标机凭原始 `claimToken` 领取一次。
6. 中央删除可交付密文，目标机将 Secret 写入 `0600` 文件。

Gateway 模式遇到 `127.0.0.1`/`localhost` 源站时，会建立仅绑定 Docker bridge 地址的最小 TCP relay，再由网关访问 relay。源站仍只监听宿主机 loopback，relay 不监听公网地址；CLI 必须从网关容器内完成源站预检，失败时禁止切换 Nginx。

状态依次为：

```text
pending → provisioning → approved → consumed
                    └──→ failed
pending ───────────────→ rejected / expired
```

## 两种目标站模式

### Gateway

适用于手搓网页和没有 OIDC 能力的应用。登录网关：

- 完成 Authorization Code + PKCE；
- 将会话保存到独立 PostgreSQL；
- 覆盖外部传入的 `X-KAI-*`，只注入已验证身份；
- 把已认证请求转发到只在内网开放的原应用。

### Native OIDC

适用于 New API 等自带 OIDC 的系统。KAI 只负责认证，原系统继续负责额度、
分组、角色、Root 和 API Token。`/v1/*` 不经过浏览器登录网关。

## 中央边界

- 公共路径只有安装包下载、创建待审批请求、最小化状态查询和一次性领取。
- 申请状态接口以不可枚举的 UUID 作为只读能力，只返回站点、模式、时间和状态，不返回 Secret、领取摘要或审批能力；跨域读取只允许 `https://log.kai.com`。
- 单请求审批与全局列表都要求 `kai-enroll` Client 的 `admin` 角色；审批 POST 还要求与请求绑定的 HMAC CSRF Token。
- Nginx 清空外部 `X-KAI-*`，身份头只能由登录网关注入。
- Initial Access Token、注册访问 Token 和 Client Secret 不返回给浏览器。
