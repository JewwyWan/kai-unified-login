# 架构

## 组件

```mermaid
flowchart LR
  Owner["目标站点 Agent"] -->|"request + HTTPS 域名证明"| Broker["中央 Enrollment Service"]
  Owner -->|"只读 STATUS_URL"| Status["log.kai.com 申请状态"]
  Status -->|"最小化状态查询"| Broker
  Gateway["kai-enroll 登录网关"] --> Broker
  Broker -->|"受限 Initial Access Token"| Keycloak["KAI Keycloak"]
  Broker -->|"一次性加密 Client 配置"| Owner
  Visitor["公司成员 / 新访客"] -->|"OIDC + Passkey 或邮箱/用户名 + 密码"| Keycloak
  Keycloak -->|"Authorization Code + PKCE"| Site["目标 *.kai.com 网站"]
```

## 异机接入状态机

1. 目标机生成 256-bit `claimToken`，只提交其 SHA-256 摘要。
2. 中央创建 2 小时有效的 `verifying` 请求，返回与 request id、origin 和 claim hash 绑定的 HMAC 证明。
3. Agent 在目标域名 HTTPS 精确路径临时发布证明并调用 `verify`。
4. 中央要求全部 DNS 结果为公网地址，并用解析 IP 直连、原域名 Host/SNI 和显式证书主机名校验拉取证明；不跟随重定向，限制超时和响应体。
5. 证明匹配后以原子状态转换取得唯一 provisioning 权，自动创建 OIDC Client。
6. Client Secret 加密暂存；目标机凭原始 `claimToken` 领取一次。
7. 中央删除可交付密文，目标机将 Secret 写入 `0600` 文件并移除临时证明。

Gateway 模式遇到 `127.0.0.1`/`localhost` 源站时，会建立仅绑定 Docker bridge 地址的最小 TCP relay，再由网关访问 relay。源站仍只监听宿主机 loopback，relay 不监听公网地址；CLI 必须从网关容器内完成源站预检，失败时禁止切换 Nginx。

状态依次为：

```text
verifying → provisioning → approved → consumed
                      └──→ failed
verifying ───────────────→ expired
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

- 公共路径只有安装包下载、创建/验证请求、最小化状态查询、一次性领取，以及精确形态的每站登录事件上报。
- 申请状态接口以不可枚举的 UUID 作为只读能力，只返回站点、模式、时间和状态，不返回 Secret、领取摘要或审批能力；跨域读取只允许 `https://log.kai.com`。
- 新请求无需人工审批；旧审批路由只作历史应急兼容。Founder 管理操作要求 `kai-enroll` Client 的显式 `admin` 角色和 HMAC CSRF Token。
- Nginx 清空外部 `X-KAI-*`，身份头只能由登录网关注入。
- Initial Access Token、注册访问 Token 和 Client Secret 不返回给浏览器。
- PMAI 的 Browser Flow 提供两个同等效力的备选分支：Passkey，或邮箱/用户名 + 密码；任一分支成功后直接完成 OIDC 登录，不再追加第二因素或凭据登记。
- 注册流程要求邮箱和密码，并把邮箱作为新账号标识，不再强制另填用户名；已有账号仍可使用原用户名登录。Passkey 仅为登录后的可选增强项。不得默认分配或在登录时触发 TOTP、恢复码、Authenticator App、Passkey required action。
- 当前生产仅 `pmai-web` 通过客户端级 Browser Flow Override 启用混合认证；Realm 全局旧流程未切换，其他现有 Client 需单独灰度后启用。
