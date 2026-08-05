# KAI Realm 全局 Passkey / 密码双路径运行手册

本手册用于重建或审计 KAI Realm 的全局认证基线。所有现有和未来业务 Client 默认继承两条等效路径：

- 已登记 Passkey：从登录首页的显式 Passkey 入口直接完成认证。
- 邮箱或已有用户名 + 密码：直接完成认证。

任一路径成功后都不得进入 TOTP、恢复码、Authenticator App、强制改密或强制登记 Passkey 页面。

## 变更前

1. 备份 Keycloak PostgreSQL、Realm、认证流、Required Actions、User Profile、全部业务 Client 的 Flow Binding，以及受影响用户的 credential 类型和 requiredActions。
2. 备份 Compose 与 `log.kai.com` 指南；Client Secret 只能进入权限为 `0600` 的备份，不能输出到终端或 Git。
3. 记录 Realm 原全局 Browser Flow 和全部 Client Override，保留原流程作为回滚目标，不原地覆盖或删除。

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
- `verifyEmail=true`
- `resetPasswordAllowed=true`
- `CONFIGURE_TOTP enabled=false/defaultAction=false`
- `CONFIGURE_RECOVERY_AUTHN_CODES enabled=false/defaultAction=false`
- `webauthn-register-passwordless enabled=true/defaultAction=false`
- `UPDATE_PASSWORD enabled=true/defaultAction=false`

将 `identity-platform/keycloak/user-profile/kai-user-profile.json` 更新到
`/admin/realms/kai/users/profile`。邮箱是唯一必填资料，`firstName`、`lastName` 保持可选；更新后必须 GET 回读比较。

SMTP 必须先完成认证与测试投递，再打开 `verifyEmail` 和 `resetPasswordAllowed`。新注册账号只有点击验证链接后才能完成登录；忘记密码使用同一通道发送一次性重置链接。SMTP 密码不得进入导出文件、日志或 Git。

在 `Reset credentials` 流程中把 `Reset - Conditional OTP` 设为 `DISABLED`，避免密码找回后要求用户安装或重配 Authenticator App。

## Realm 全局双路径

先创建未绑定的新 Browser Flow 并验证结构，再把 Realm 全局 `browserFlow` 绑定到
`KAI Integrated Passkey Password Browser 20260804`。该流程只包含 Cookie 与 Keycloak 26.3 的
`Username Password Form`；Passkey 按钮由这个表单的官方集成功能完成认证。不得在它后面再串联
`WebAuthn Passwordless Authenticator`，否则用户会在已经完成一次 PIN/生物识别后再次进入 Passkey 页面。

清除业务 Client 的特殊 Browser Flow Override，确保现有 Client 立即继承全局双路径，未来 Client 创建后也自动继承。

执行顺序只能是先切换 Realm 全局 Flow 并读回断言，再清除旧 Client Override。Keycloak 26.3.1 清除 Override 时必须提交空值，例如
`authenticationFlowBindingOverrides={"browser":""}`；提交空对象不会删除旧值。网络中断导致结果不明时，必须先 GET 当前 Realm 与 Client 状态，不能盲写。

密码分支不得包含 OTP、恢复码或 OTP bootstrap。不要删除已有 Passkey、密码、OTP 或恢复码 credential。

从受影响用户 `requiredActions` 中只移除本次历史遗留的：

- `CONFIGURE_TOTP`
- `CONFIGURE_RECOVERY_AUTHN_CODES`
- `UPDATE_PASSWORD`

保留 `VERIFY_EMAIL` 等无关动作。不要把用户名、邮箱、credential ID 或 Secret 打到公开日志。

## 历史 Passkey-only 账号

4 个历史 Passkey-only 账号没有用户本人知晓的密码。不能为其静默生成未知密码，也不能重新添加阻断式 `UPDATE_PASSWORD`。
账号本人应在仍可使用 Passkey 时进入：

```text
https://id.kai.com/realms/kai/account/#/security/signingin
```

并自愿设置自己的密码。新注册账号从创建时就具备密码路径。

## 验收

使用一次性测试账号并在结束时删除账号和业务会话，至少验证：

1. 注册页没有独立 username，必填项只有邮箱、密码和确认密码；不登记 Passkey 也能回到发起登录的站点。
2. 可选登记 Passkey 后，服务器 credential 类型为 `password` 与 `webauthn-passwordless`。
3. Chrome 点击显式 Passkey 入口可直达业务站点。
   完成一次 PIN/生物识别后不得再次出现 `Passkey login` 或第二个 `Sign in with Passkey` 页面。
4. Chrome 有 Passkey 时仍可使用邮箱/用户名 + 密码直达。
5. Edge 或无该 Passkey 的浏览器可使用邮箱/用户名 + 密码直达。
6. 每次登录后站点身份接口成功，退出后会话失效。
7. 所有路径的导航历史均不包含 `/login-actions/required-action`。
8. Realm 全局 Flow Binding 正确，所有业务 Client 都没有特殊 Browser Flow Override。
9. Keycloak、各业务网关和数据库 healthy；所有 Client Secret 与变更前一致。

## 回滚

若任一生产验收失败且全局切换与 Override 清理均已完成，先恢复变更前记录的 Client Override 并读回确认，再恢复 Realm 原全局 Browser Flow，避免原本受保护的 Client 在回滚窗口落入旧全局流。若只完成了全局切换，则直接恢复 Realm 原 Flow。不要删除新流程或任何用户 credential。
若 Passkey 功能门导致 Keycloak 无法 healthy，则恢复 Compose 备份并重建原容器。最后回读 Realm、Client、Required Actions、服务健康和公开登录页。
