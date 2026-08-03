# PMAI Passkey / 密码双路径运行手册

本手册用于重建或审计 2026-08-03 的 PMAI 单客户端灰度。目标只有两条等效路径：

- 已登记 Passkey：从登录首页的显式 Passkey 入口直接完成认证。
- 邮箱或已有用户名 + 密码：直接完成认证。

任一路径成功后都不得进入 TOTP、恢复码、Authenticator App、强制改密或强制登记 Passkey 页面。

## 变更前

1. 备份 Keycloak PostgreSQL、Realm、认证流、Required Actions、User Profile、PMAI Client 和受影响用户的 credential 类型及 requiredActions。
2. 备份 Compose 与 `log.kai.com` 指南；Client Secret 只能进入权限为 0600 的备份，不能输出到终端或 Git。
3. 记录 PMAI 原 Browser Flow Override，保留原流程作为回滚目标，不原地覆盖或删除。

## Keycloak 26.3.1 功能门

Compose 必须包含：

```yaml
KC_FEATURES: passkeys:v1
```

重建 Keycloak 容器并等待 healthy 后，从完整 `/admin/serverinfo` 响应断言：

```text
features[name=PASSKEYS].enabled == true
```

不要用 `kcadm --fields features` 做此断言；26.3.1 会把数组元素裁成空对象。

Realm 顶层字段必须为 JSON Boolean：

```json
"webAuthnPolicyPasswordlessPasskeysEnabled": true
```

## Realm 与注册

- `registrationEmailAsUsername=true`
- `loginWithEmailAllowed=true`
- `duplicateEmailsAllowed=false`
- `CONFIGURE_TOTP enabled=false/defaultAction=false`
- `CONFIGURE_RECOVERY_AUTHN_CODES enabled=false/defaultAction=false`
- `webauthn-register-passwordless enabled=true/defaultAction=false`
- `UPDATE_PASSWORD enabled=true/defaultAction=false`

将 `identity-platform/keycloak/user-profile/kai-user-profile.json` 更新到
`/admin/realms/kai/users/profile`。邮箱是唯一必填资料，`firstName`、`lastName` 保持可选；更新后必须 GET 回读比较。

SMTP 上线前邮箱未经验证，只能作为登录标识，不能作为所有权证明。

## PMAI 客户端灰度

创建未绑定的新 Browser Flow，验证结构后只把 `pmai-web` 的 Browser Flow Override 指向
`KAI Passkey Password Browser 20260803`。Realm 全局流和其他 Client 不在本次操作中切换。

密码分支不得包含 OTP、恢复码或 OTP bootstrap。不要删除已有 Passkey、密码、OTP 或恢复码 credential。

从用户 `requiredActions` 中只移除本次历史遗留的：

- `CONFIGURE_TOTP`
- `CONFIGURE_RECOVERY_AUTHN_CODES`
- `UPDATE_PASSWORD`

保留 `VERIFY_EMAIL` 等无关动作。不要把用户名、邮箱、credential ID 或 Secret 打到公开日志。

## 历史 Passkey-only 账号

历史账号可能没有 password credential。不能为其静默生成未知密码，也不能重新添加阻断式 `UPDATE_PASSWORD`。
账号本人应在仍可使用 Passkey 时进入：

```text
https://id.kai.com/realms/kai/account/#/security/signingin
```

并自愿设置自己的密码。新注册账号从创建时就具备密码路径。

## 验收

使用一次性测试账号并在结束时删除账号和 PMAI 会话，至少验证：

1. 注册页没有独立 username，必填项只有邮箱、密码和确认密码；不登记 Passkey 也能回到 PMAI。
2. 可选登记 Passkey 后，服务器 credential 类型为 `password` 与 `webauthn-passwordless`。
3. Chrome 点击显式 Passkey 入口可直达 PMAI。
4. Chrome 有 Passkey 时仍可使用邮箱/用户名 + 密码直达。
5. Edge 或无该 Passkey 的浏览器可使用邮箱/用户名 + 密码直达。
6. 每次登录后 `/api/me` 为 200，退出后为 401。
7. 所有路径的导航历史均不包含 `/login-actions/required-action`。
8. Keycloak、PMAI 网关和数据库 healthy；PMAI Client Secret 与变更前一致。

## 回滚

若任一生产验收失败，只恢复 PMAI 原 Browser Flow Override；不要删除新流程或任何用户 credential。
若 Passkey 功能门导致 Keycloak 无法 healthy，则恢复 Compose 备份并重建原容器。最后回读 Realm、Client、Required Actions、服务健康和公开登录页。
