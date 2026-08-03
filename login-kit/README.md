# KAI Login Kit

把任意 `*.kai.com` 站点快速接入 `https://id.kai.com`。每个站点使用独立 OIDC Client、独立 Secret、独立 PostgreSQL 会话和 host-only Cookie；不共享 `.kai.com` Cookie，业务应用不接触 KAI 密码或 Token。

## 最简接入

### 网站与 KAI 中央控制面在同一服务器

默认安装目录是 `/opt/kai-login-kit`，运行数据统一保存在 `/var/lib/kai-login`。

第一次只构建一次公共镜像：

```bash
cd /opt/kai-login-kit
sudo ./bin/kai-site build
```

每接入一个站点执行一条命令：

```bash
sudo ./bin/kai-site add supplier https://supplier.kai.com http://127.0.0.1:3100 8091
```

参数依次是：

```text
client-id
站点公网 HTTPS origin
原业务服务的内网 origin
网关在宿主机监听的空闲端口
```

原服务监听宿主机 `127.0.0.1:3100` 时必须照原样填写。v1.3.6 会自动建立仅 Docker 内部可达的 TCP 中继，并在报告成功前从网关容器内验证源站连通性；不要手工替换成 `host.docker.internal`。

然后把该域名的**全部公网流量**转到生成的网关端口。生成的模板位于：

```text
/var/lib/kai-login/kai-login-sites/supplier/nginx.conf
```

完成后访问 `https://supplier.kai.com`，未登录用户会自动进入 KAI 注册/登录。完成单客户端灰度的站点可使用已有 Passkey 直接登录，或使用邮箱/用户名 + 密码直接登录；当前生产仅 PMAI 启用该流程，其他 Client 不会自动切换。所有已登录 KAI 用户默认获得站点普通 `user` 身份；`admin` 只能由平台管理员单独授予。

### 网站在其他服务器

其他服务器不要复制 `/data/paddi` 路径，也不需要获得中央 Keycloak 的 SSH 权限。先在目标服务器安装本包，然后发起一次性接入请求：

```bash
sudo ./bin/kai-enroll request gateway supplier https://supplier.kai.com site-owner
```

最后一个参数是站长的 KAI 用户名。命令输出 `REQUEST_ID`、`VERIFICATION_PATH`、`VERIFICATION_TOKEN` 和只读 `STATUS_URL`。Agent 将精确证明临时发布到目标域名的 HTTPS Nginx，`nginx -t` 通过并 reload 后直接继续，无需人工审批：

```bash
sudo ./bin/kai-enroll complete gateway REQUEST_ID http://127.0.0.1:3100 8091
```

`complete` 自动执行域名验证、独立 Client 开通、一次性领取和网关 attach。成功后立即移除临时证明，再次执行 `nginx -t` 和 reload。若验证失败，不会创建 Client，也不能绕过公网 DNS、TLS 主机名或精确内容检查。

本机生成的领取凭据只保存在 `0600` 文件中；Client Secret 通过 HTTPS 一次性领取并直接写入目标服务器，不能显示到聊天、网页或终端日志。`complete` 会在生成 Nginx 模板前验证网关到业务源站；若旧版站点已出现 `UPSTREAM_UNAVAILABLE`，升级本包后执行：

```bash
sudo ./bin/kai-site repair-upstream supplier http://127.0.0.1:3100
sudo ./bin/kai-site verify supplier
```

## 自带账号系统的开源项目

如果项目本身支持 OIDC（例如 New API），优先使用其原生 OIDC，不要把整个 API 域名套在浏览器网关后面。创建 Client：

```bash
./bin/kai-site native paddi https://paddi.kai.com /api/oauth/oidc
```

New API 位于其他服务器时使用：

```bash
sudo ./bin/kai-enroll request native model-hub https://model-hub.kai.com /api/oauth/oidc site-owner
sudo ./bin/kai-enroll complete native REQUEST_ID
```

配置会保存到：

```text
/var/lib/kai-login/kai-native-oidc/paddi/oidc.env
```

然后在开源项目后台填写 Discovery URL、Client ID 和 Client Secret。项目原有用户、额度、API Token 和业务角色继续由项目自己管理；KAI 只负责认证。New API 的 `/v1/*` 等机器 API 仍使用自己的 Bearer Token，不能被浏览器登录重定向。

Native OIDC 当前不会由 Login Kit 自动上报登录统计，管理后台会明确显示“统计未配置”，不会把未知数据展示成 `0`。

## 业务应用读取身份

登录网关会删除客户端伪造的同名头，然后向内网业务注入：

```http
X-KAI-Issuer: https://id.kai.com/realms/kai
X-KAI-Subject: <稳定 subject>
X-KAI-Username: <用户名>
X-KAI-Name: <显示名>
X-KAI-Email: <可变资料>
X-KAI-Roles: user,admin
```

`Username`、`Name` 或 `Email` 含中文等非 ASCII 字符时，网关会把对应值编码为 UTF-8 百分号格式，并附加
`X-KAI-Username-Encoding`、`X-KAI-Name-Encoding` 或 `X-KAI-Email-Encoding: percent-utf8`。
业务仅在相应 Encoding 头存在时使用 `decodeURIComponent` 解码；ASCII 值保持原样。

业务永久用户键必须使用：

```text
X-KAI-Issuer + X-KAI-Subject
```

邮箱和用户名不得作为永久主键。原业务服务必须只监听 loopback、Docker 内网或安全组内网，不能保留绕过登录网关的公网入口。

## 常用命令

```bash
# 给管理员授权
./bin/kai-site grant supplier bob admin

# 查看站点网关
./bin/kai-site status supplier

# 健康重启；数据库会话不会丢失
./bin/kai-site restart supplier

# 查看脱敏网关日志
./bin/kai-site logs supplier

# 列出已经生成的站点
./bin/kai-site list
```

站点自身可调用：

```text
GET  /auth/login
GET  /auth/callback
GET  /api/me
POST /auth/logout
GET  /auth/logout/kai
POST /auth/logout/kai
POST /auth/backchannel-logout
```

`GET /auth/logout/kai` 提供通用退出确认页面，因此旧站点不修改前端也能提供退出入口。

## 默认安全策略

- Authorization Code + PKCE S256
- confidential client、`client_secret_basic`
- 精确 callback、post logout 和 backchannel logout
- 禁用 implicit、direct grant、service account、device grant、CIBA
- 默认接受所有已认证 KAI 用户并映射为普通 `user`
- `admin` 仍使用站点独立 Client Role，由平台管理员显式授予
- `iss + sub` 永久身份键
- Secure、HttpOnly、SameSite=Lax、host-only `__Host-` Cookie
- OIDC 事务和应用会话持久化到站点独立 PostgreSQL
- 敏感事务和 ID Token 使用 `pgcrypto` 加密
- Backchannel logout 验签及持久 replay 防护
- 登录成功后仅向中央上报基于 `iss + sub` 的匿名稳定键；每站独立上报 Token，失败不阻断用户登录
- 应用会话 idle 30 分钟、absolute 8 小时
- PMAI 灰度浏览器登录支持 Passkey，或邮箱/用户名 + 密码，两种方式成功后都直接完成登录
- 新用户注册必须填写邮箱和密码，邮箱作为新账号标识且不再强制另填用户名；Passkey 可选，普通用户不得被强制配置 TOTP、恢复码或 Authenticator App

## 上线验收

每个站点必须逐项确认：

1. 公网访问自动 302 到 `id.kai.com`。
2. 新用户使用邮箱和密码注册，邮箱作为新账号标识；不登记 Passkey 也能完成注册和后续密码登录。
3. 未显式授权角色的用户只能得到普通 `user`，不能获得 `admin`。
4. `/api/me` 只返回安全资料和角色。
5. 原业务收到正确的 `X-KAI-Issuer`、`X-KAI-Subject` 和角色。
6. 直接访问原业务公网地址不可绕过网关。
7. 重启 gateway 后有效会话仍存在。
8. 本地退出和 KAI 全局退出有效。
9. 已有 Passkey 可直接登录；在另一浏览器或设备上使用邮箱/用户名 + 密码也可直接登录，两条路径后均不得出现 TOTP、恢复码、Authenticator App 或强制 Passkey 登记。
10. 不在日志、Git、截图或工单中展示 `secrets.env`、密码、TOTP 动态码、恢复码或 Passkey。

## 文件位置

```text
/opt/kai-login-kit/                    公共接入包，只读源码与镜像构建文件
/var/lib/kai-login/kai-login-sites/<client>/  每站点运行配置
  runtime.env                          非秘密配置，0600
  secrets.env                          Client/数据库/会话秘密，0600
  compose.yml                          独立网关和 PostgreSQL
  upstream-relay.compose.yml           loopback 源站的内部中继覆盖（按需生成）
  nginx.conf                           全站反向代理模板
```

不要复制某个站点的 `secrets.env` 给另一个站点，不要使用通配符 Redirect URI，不要把所有站点做成一个万能 Client。
