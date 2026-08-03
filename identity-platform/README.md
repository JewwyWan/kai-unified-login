# KAI Identity Platform

KAI 统一身份平台首期实现。身份服务使用 Keycloak，业务站点通过 OpenID Connect Authorization Code + PKCE 接入，不共享 `.kai.com` Cookie。

## 首期边界

- Realm：`kai`
- 身份域名：`https://id.kai.com`
- 首个客户端：TalentSift (`https://talentsift.kai.com`)
- Realm 默认认证：WebAuthn Passwordless / Passkey（`KAI Passkey Browser`）
- 双路径认证灰度：仅生产 `pmai-web` 客户端覆盖为 `KAI Passkey Password Browser 20260803`，已有 Passkey 可直接登录，或使用邮箱/用户名 + 密码直接登录；两种方式同等有效
- TalentSift 与其他客户端尚未切换混合认证，仍跟随 Realm 默认流程
- 禁用 implicit flow、password grant/direct grant、device grant 和 CIBA
- 业务账户永久键：严格验证后的 `iss + sub`

## 前置条件

Passkey 依赖稳定 HTTPS 域名。裸 IP 或 HTTP 只能用于容器健康验证，不能作为正式验收环境。

## 安全启动

```bash
cp .env.example .env
chmod 600 .env
# 为数据库、bootstrap 管理员和 TalentSift client 分别生成独立随机秘密
node scripts/validate-realm.mjs
node scripts/render-realm.mjs
docker compose config
docker compose up -d
```

Realm 模板不会保存生产 Client Secret。部署前由 `scripts/render-realm.mjs` 生成被 `.gitignore` 排除的 `build/realm/kai-realm.json`，生成后必须校验：

```bash
node scripts/validate-realm.mjs build/realm/kai-realm.json
```

Realm 导入接口不包含 Declarative User Profile。首次导入或灾备恢复后，还必须由已认证的 `kcadm` 管理会话把
`keycloak/user-profile/kai-user-profile.json` 更新到 `realms/kai/users/profile`；该文件只要求邮箱，姓名字段保持可选。
更新后重新读取该端点并与文件比较，不能只依据 Realm 模板判断注册表单已经简化。

不要对已存在的生产 Realm 依赖重复导入覆盖；后续变更应通过受审计的管理操作执行，并在变更前备份数据库。

## OIDC 与 TalentSift

公开 Discovery：

```text
https://id.kai.com/realms/kai/.well-known/openid-configuration
```

TalentSift 使用 confidential client `talentsift`、Authorization Code、PKCE S256 和 `client_secret_basic`。只允许以下精确地址：

```text
callback:            https://talentsift.kai.com/auth/callback
post logout:         https://talentsift.kai.com/auth/logged-out
backchannel logout:  https://talentsift.kai.com/auth/backchannel-logout
```

禁用 implicit、direct access grants、service account、device grant 和 CIBA。`roles` client scope 的 `client roles` mapper 必须把 `resource_access.${client_id}.roles` 同时加入 ID Token、Access Token、UserInfo 和 Introspection；TalentSift 只接受 `user` 或 `admin` 角色。

## Bootstrap

1. 首次启动后以临时 bootstrap 管理员进入管理控制台。
2. 创建使用独立强密码的实名管理员；管理员可在确认密码登录可用后自愿登记 Passkey。
3. 验证新管理员可登录后，删除/禁用临时 bootstrap 管理员。
4. 普通用户通过公开注册创建账号时必须填写邮箱和符合策略的密码，邮箱作为新账号标识且不再强制另填用户名；Passkey 登记可选，不得默认分配 TOTP、恢复码或 Passkey required action。管理员预创建的账号如分配了临时密码，还需先完成密码更新。
5. SMTP 配置完成前，不开放无人值守的账号恢复。

### PMAI 双路径认证与可选 Passkey

PMAI 流程把 Passkey 与密码作为两种同等有效的登录方式：

```text
输入邮箱或已有用户名
├─ 使用已登记 Passkey 登录
└─ 使用密码登录
```

任一路径认证成功后都直接完成 OIDC 登录，不得再进入 Mobile Authenticator、恢复码或强制 Passkey 配置页面。新注册账号立即具备密码路径；历史 Passkey-only 用户不会被强制改密阻断登录，应在仍可使用 Passkey 时进入 KAI Account 的“Signing in”页面自愿设置自己的密码。用户可自愿登记 Passkey，但不能删除密码 credential，否则会重新引入换设备后无法登录的风险。密码、TOTP 动态码、恢复码和 Passkey 不得进入日志、聊天、截图、Realm 模板或 Git。

Keycloak 26.3.1 必须以 `KC_FEATURES=passkeys:v1` 启动，并在 Realm 设置 `webAuthnPolicyPasswordlessPasskeysEnabled=true`，登录页才会同时提供显式 Passkey 按钮和邮箱/用户名输入框。Realm 全局 `browserFlow` 在灰度期间继续保持 `KAI Passkey Browser`；生产环境仅通过 `pmai-web` 的客户端级 Browser Flow Override 指向 `KAI Passkey Password Browser 20260803`，不得顺带切换 TalentSift 或其他客户端。

正式环境至少需要两名使用独立强密码的实名管理员。Passkey 对管理员和普通用户都属于可选增强项，不能成为完成注册或登录的前置条件。全部管理员验证完成后才能删除或禁用 master bootstrap admin，并轮换 bootstrap secret。

## 数据边界

- Keycloak PostgreSQL 仅位于内部 Docker 网络。
- Keycloak HTTP 只绑定服务器 loopback，由 Nginx 终止 TLS。
- TalentSift 不接触 Passkey 私钥；浏览器不保存 ID/Access/Refresh Token。
- TalentSift 上传归属按 `owner_iss + owner_sub` 保存；遗留匿名 UUID 上传不自动认领。

## 会话与退出

- Keycloak SSO idle 30 分钟、max 8 小时。
- TalentSift 建立自己的 host-only、Secure、HttpOnly、SameSite=Lax opaque Cookie，不共享 `.kai.com` Cookie。
- TalentSift 不在浏览器保存 ID Token、Access Token 或 Refresh Token。
- 本地退出只撤销业务站点会话；KAI 全局退出还需走 end-session 与已验证的 Backchannel logout。
- 业务永久身份键始终为经过验证的 `iss + sub`；邮箱只是可变资料，不能作主键。

## 恢复边界

当前保持 `resetPasswordAllowed=false`，SMTP 后置，不开放邮箱自助找回。Passkey 不在当前设备时，灰度客户端直接使用邮箱/用户名 + 密码；密码不可用但账号仍有可用 Passkey 时可用 Passkey 登录。两者都不可用时，由管理员人工核验身份，撤销旧凭据和全部业务会话，再设置新密码；Passkey 仍由用户自行决定是否登记。不得把邮箱地址当 SMTP 密码，也不得通过业务站点收集 KAI 密码。

SMTP 与邮箱验证启用前，注册邮箱只是未验证的登录标识，不能作为邮箱所有权证明。唯一邮箱可能被他人抢先注册；必须保留注册限速、管理员人工申诉与更正流程，不得仅凭来信地址重置或转移账号。

## 备份

数据库备份必须加密后离机保存，并定期执行恢复演练：

```bash
docker compose exec -T keycloak-db pg_dump -U "$KC_DB_USER" -d "$KC_DB_NAME" -Fc > backups/keycloak-$(date -u +%Y%m%dT%H%M%SZ).dump
```

恢复应在隔离的临时数据库中演练，不能直接覆盖生产数据库。

每次生产身份变更前还应保存当前 Compose、脱敏环境配置、独立 secrets、Realm 配置导出、镜像版本与校验和。回滚必须使用已验证恢复点；不要删除历史备份，也不要把真实 secrets 放入备份清单、命令输出或 Git。

## 下一站点接入

每个站点必须使用独立 Client ID、Client Secret、精确 Redirect URI 和 Web Origin。禁止通配符回调，业务表只保存 `iss + sub`，不得以邮箱作为永久主键。

新客户端不会因 Realm 中存在混合流程而自动切换。完成单客户端测试、备份和回滚演练后，才能为该客户端单独设置 Browser Flow Override；不得直接修改 Realm 全局 `browserFlow` 扩大灰度范围。
