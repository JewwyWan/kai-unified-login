# 上线验收清单

## 站点维护者接入

- [ ] 安装包 SHA-256 与指导页公布值一致。
- [ ] `request` 输出 `REQUEST_ID`、精确 `VERIFICATION_PATH/TOKEN` 和只读 `STATUS_URL`，不输出 claim token 或 Client Secret。
- [ ] DNS 任一地址为私网、loopback、链路本地、保留或文档地址时整次验证失败。
- [ ] TLS 证书按原域名校验；证明拉取不跟随重定向，并限制超时和响应体。
- [ ] 正确证明只自动开通一次；并发 verify 不会重复创建 Client。
- [ ] 错误 claim token 不能 verify 或 consume。
- [ ] 自动开通后 `complete` 只能成功一次；不得把正式流程误报为等待人工审批。
- [ ] 状态页依次显示已提交、验证域名、自动开通和已完成；失败、过期有明确结果。
- [ ] 目标机 Secret 文件权限为 `0600`。
- [ ] Gateway 健康；公开网页匿名返回 200，只有登录按钮或受保护网页触发 KAI 登录跳转。
- [ ] 原应用无可从公网绕过 Gateway 的地址。
- [ ] 客户端伪造的 `X-KAI-*` 不会到达原应用。
- [ ] New API 的 `/v1/*` 和既有 API Token 不受影响。
- [ ] New API 已启用 KAI OIDC 时复用官方设置中的现有 `client_id`，即使本机没有 `oidc.env` 也不得创建重复 Client 或轮换 Secret。
- [ ] New API 保留历史用户的 Username/Email + Password 登录与注册，KAI OIDC 只作为并行入口。
- [ ] OIDC 回调取浏览器 authorize 请求中的真实 `redirect_uri`；不得把回调后调用的内部 `/api/*` 路径误当成浏览器回调。
- [ ] 普通站长只能看到自己名下站点；Founder 能看全部并转移 owner。
- [ ] 普通用户不能通过伪造 `X-KAI-*` 获得 Founder 权限。
- [ ] 错误统计 Token 返回 401；正确 Token 对用户去重并累计登录次数。
- [ ] 未配置统计的站点显示未知/未配置，不显示成真实 `0`。

## 新游客注册与访问

- [ ] 使用未登录、没有旧 Cookie 的真实设备打开目标站。
- [ ] 打开首页、模型广场等已标记 PUBLIC 的页面时保持游客可见，不自动跳转 `id.kai.com`。
- [ ] 点击显式登录按钮或访问已标记 PROTECTED 的控制台/个人中心后，才跳转到 `id.kai.com`，并保留安全的站内返回路径。
- [ ] API 未登录返回 401 而不是浏览器 302；静态资源不会被错误拦截。
- [ ] “Register” 可创建新的普通 KAI Account。
- [ ] 注册表单必须要求邮箱和符合策略的密码，邮箱作为新账号标识且不再强制另填用户名；Passkey 登记为可选项，并且可以安全跳过。
- [ ] 完成后回到最初访问的目标站。
- [ ] `/api/me` 中 `iss + sub` 稳定，用户默认为普通 `user`。
- [ ] 新游客不能自行获得 `admin` 或 Root。
- [ ] 退出后目标站会话失效；已登记 Passkey 的用户可以用 Passkey 直接登录、回跳并退出，成功后不出现额外设置页面。
- [ ] 在另一设备或无该 Passkey 的浏览器直接输入邮箱或用户名 + 密码，可以登录、回跳并退出。
- [ ] Passkey 与密码两条路径都不得要求 TOTP、恢复码、Authenticator App，也不得强制登记或重新登记 Passkey。
- [ ] 重启网关后会话策略仍正常。

## 当前验证记录

- Login Kit 单元/安全测试：13 项通过。
- Enrollment Service 单元/安全测试：6 项通过。
- Native OIDC 异机创建、审批、一次性领取：通过。
- Gateway 异机创建、审批、启动、保护页跳转：通过。
- 集中管理员审批：普通用户拒绝、无效 CSRF 拒绝、管理员签名审批、一次性领取：通过。
- 线上 v1.3.3 安装包：Ubuntu 下载校验、LF Shell 执行、申请、审批、`complete native`、`0600` 文件与临时状态删除：通过。
- `log.kai.com`：三项未完成时隐藏提示词、错误域名拒绝、完成后生成、桌面与 390px 移动视口：通过。
- 线上 v1.3.4 状态闭环：CLI 输出 `STATUS_URL`，公开接口仅允许 `log.kai.com` 跨域读取，页面实时显示 `pending → approved → consumed`：通过。
- v1.3.5 loopback 上游：自动内部中继，网关容器视角预检通过后才允许切换 Nginx；隔离站点代理请求返回 200，旧站可用 `repair-upstream` 原地修复：通过。
- 状态页：已提交、已审核、已通过、拒绝、失败、过期文案与 390px 移动视口：通过。
- 原 Passkey-only 基线的匿名注册表单、普通用户创建和强制 Passkey 注册步骤：仅为历史记录，不再作为当前验收标准。
- 真实设备的新游客注册，以及 Passkey、邮箱/用户名 + 密码两条直达路径的登录、最终回跳和退出：需人工执行验收。

## 2026-08-01 v1.3.6 生产验收记录

- Enrollment Service 单元/安全测试：18 项通过；Login Kit 单元/安全测试：15 项通过。
- `2027.kai.com` 真实受控域名自动接入：提交、域名证明、自动创建 Keycloak Client、一次性领取 Native OIDC 配置全部通过；测试 Client、申请、配置和证明路径已清理。
- 登录统计上报：错误站点令牌返回 401；正确令牌连续上报两次返回 204；同一匿名用户聚合为 1 人、2 次登录。
- 身份边界：公网伪造 `X-KAI-*` 不能进入中央管理页或站点 `/api/me`。
- 线上容器：中央 Broker/Gateway 与 `pmai`、`paddi`、`2027` 三个站点网关均为 healthy，网关镜像统一为 v1.3.6。
- 线上链接：`pmai.kai.com`、`paddi.kai.com`、`2027.kai.com`、`talentsift.kai.com` 登录入口均可达，并已显示在 `log.kai.com` 首页卡片。
- v1.3.6 安装包 SHA-256：`9576942bb707ff682966f4b35c2e2258df7df093404ee282ed5d40218fa819ca`；生产下载与指南公布值一致。
- 真实新用户使用邮箱和密码注册，Passkey 与邮箱/已有用户名 + 密码两条直达登录路径，以及站长本人首次进入管理页，仍需要由本人完成交互式浏览器验收。

## 2026-08-04 Realm 全局认证纠偏生产验收记录

- Realm 全局 Browser Flow 已绑定 `KAI Integrated Passkey Password Browser 20260804`；业务 Client 不保留特殊 Browser Flow Override，所有现有和未来 Client 默认继承全局双路径。
- Keycloak 26.3.1 已以 `passkeys:v1` 功能启动，运行时 `PASSKEYS enabled=true`；Realm 的 `webAuthnPolicyPasswordlessPasskeysEnabled=true`，登录首页显式提供 Passkey 入口并保留邮箱/用户名输入。
- 受控 Chrome/Edge E2E 已全部通过：邮箱和密码注册直达、可选登记 Passkey、Passkey 直达、Chrome 密码直达、Edge 无 Passkey 时密码直达。每次成功登录后 `/api/me` 为 200，退出后为 401。
- 上述每条成功路径均检查 URL 历史，不存在 `/login-actions/required-action`；没有出现 Mobile Authenticator、TOTP、恢复码或强制 Passkey 配置页面。
- `CONFIGURE_TOTP` 与 `CONFIGURE_RECOVERY_AUTHN_CODES` 已禁用且不是默认动作；`webauthn-register-passwordless` 保持可用但不是默认动作。历史强制动作已从受影响用户移除，没有删除任何现有凭据。
- 新用户注册必须填写邮箱和密码，邮箱作为账号标识且不再强制另填用户名；不登记 Passkey 仍可完成注册。真实换机后的 Passkey 可见性仍取决于凭据提供方，但密码路径独立且同等有效，不依赖 Passkey 同步。
- 4 个历史 Passkey-only 账号仍没有用户本人知晓的密码；不得为其静默生成密码或重新添加阻断式 `UPDATE_PASSWORD`。账号本人应在仍可使用 Passkey 时，从 KAI Account 的“Signing in”页面自愿设置自己的密码。
- 同一个一次性账号从 PMAI 完成邮箱和密码注册后，使用现有 KAI SSO 会话分别回调 Paddi、2027 与 TalentSift；四站 `/api/me` 均返回相同邮箱、普通 `user` 角色，四个业务数据库记录的 Keycloak subject 完全一致。
- PMAI、Paddi、2027 与 TalentSift 又分别在无旧 Cookie 的隔离浏览器上下文中使用同一邮箱和密码登录；四站都显示 Passkey 入口，密码提交、Authorization Code 回调和 `/api/me` 全部成功，导航历史均无 required-action。
- 一次性账号及四站共 8 条应用会话已精确删除；Keycloak、四站网关/应用/数据库与 Nginx 后置健康审计通过，PMAI Client Secret 与变更前一致。
- 第二个一次性账号保留 password credential，并通过 Keycloak 官方应用发起动作主动登记 resident Passkey；服务器确认 credential 类型同时包含 `password` 与 `webauthn-passwordless`，普通账号仍没有默认 Required Action。
- 使用只驻留于测试进程内存的虚拟 Passkey，明确点击 Passkey 入口依次登录 PMAI、Paddi、2027 与 TalentSift；四站回调、`/api/me`、相同 Keycloak subject 和普通 `user` 角色全部通过，无 required-action。该测试证明同一可用凭据可跨 Client 认证，不把虚拟凭据克隆等同于真实平台的云同步体验。
- 第二个一次性账号及 PMAI 3 条、Paddi 1 条、2027 1 条、TalentSift 1 条应用会话也已精确删除，测试 credential 未写入文件或日志。

## 2026-08-04 管理后台与按需登录提示词生产验收记录

- Enrollment Service 单元/安全测试：21 项通过；Login Kit 单元/安全测试：15 项通过。
- Founder 管理台已上线：可查看全部网站、站长归属、站点用户记录和登录统计；单站页面/API 只返回站内派生匿名成员编号、首次接入、最近登录和次数，不返回原始匿名键、邮箱或凭据。
- 站长的数据查询在 SQL 层按 `owner_username` 过滤；越权访问其他网站返回 404。Founder 可分配或暂停站长，但管理台不提供删除中央 KAI 账号的能力。
- `log.kai.com` 两类提示词已先要求 Agent 生成 `ROUTE_MATRIX`，再从“部分公开 + 受保护路由、公开站 + 登录按钮、纯私有后台、无法判定”四个分支中选择；无法判定时禁止切换流量，并询问“是否整页嵌入 KAI 登录（即整站保护，不是 iframe）”，附“是 / 否 / 先列路由”说明，收到回答后继续原任务。
- 提示词明确禁止打开普通网站就强制登录，也禁止 iframe Keycloak；前端只使用本站同源 `/auth/login`、`/auth/logout`、`/api/me`，PUBLIC 页面匿名 200，PROTECTED 页面或显式登录按钮才进入 OIDC，API 未登录保持 401。
- 本地 Edge 在 1440px 与 390px 实际生成手搓站/New API 提示词：四种分支、路由矩阵和反强制登录规则存在，旧的“未登录 HTML 一律跳转”不存在，无页面级横向溢出。
- 生产 Broker 为 healthy；管理 HTML 匿名请求返回登录跳转、管理 JSON 匿名请求返回 401。容器内部无真实用户数据的 Founder 冒烟检查中，页面、汇总 API、单站成员 API 均返回 200，成员响应不含 `userKey`。
- 生产回滚点：`/data/paddi/backups/kai-management-route-prompt-20260804T042444Z`。

## 2026-08-05 New API 既有 OIDC 续接纠偏

- 生命周期判断必须先读取 New API 官方设置中的 `oidc.enabled`、KAI issuer/discovery 与 `oidc.client_id`，再检查全部匹配 origin 的 `oidc.env`；候选 Client ID 和单个目录是否存在都不能证明“首次接入”。
- 已启用 KAI OIDC 的站点进入“分支零”：复用现有 Client、Secret 和双入口界面，不执行 enrollment，不创建带 `-oidc` 后缀的重复 Client。
- 浏览器回调必须从实际 authorize 请求的 `redirect_uri` 获取；明确区分 `/oauth/oidc` 这类浏览器路由与 `/api/oauth/oidc` 这类回调后的内部 API。
- Hipaddi 现网继续使用 `hipaddi`，保留 Username/Email + Password 与 `Continue with OIDC`；原 Client 同时登记精确回调 `/oauth/oidc` 和 `/api/oauth/oidc`。
- 测试误建的 `hipaddi-oidc` 未接入现网，已在备份后可逆停用；原 `hipaddi` Client、Secret、New API 用户数据和登录设置均未修改。回滚备份：`/data/paddi/backups/hipaddi-oidc-duplicate-quarantine-20260804T161117Z`。
- Founder 管理元数据已从误建的 `hipaddi-oidc` 无损纠正为现网真实 `hipaddi` 与浏览器回调 `/oauth/oidc`；纠正前没有站点成员记录。误建 enrollment 请求继续作为审计记录保留，数据库完整备份位于同一回滚目录。

## 2026-08-05 接入状态与过期审批提示纠偏

- 正式接入状态机保持 `verifying → provisioning → approved → consumed`：HTTPS 域名证明通过后自动创建独立 Client，不需要 Founder 人工审批；旧 `pending` 路由只作为历史请求应急兼容。
- Founder 总览新增自动接入状态提示，左侧“接入记录”为真实路由；状态页分别展示进行中任务、旧版应急审批和最近结果，并明确告诉用户“等待管理员审批”属于过期流程判断。
- `log.kai.com` 的手搓站与 New API 生成提示词都加入强制纠错：Agent 遇到旧日志或模型记忆要求人工审批时必须继续 `complete`，不得让站长到后台找按钮。
- Enrollment Service 1.2.2 单元/安全测试 22 项通过；生产 Broker/Gateway 均为 healthy，匿名管理请求仍返回 401，Founder 内部冒烟页返回 200 且不含 Claim、密文或 Secret 字段。
- 生产接入状态为 7 条已完成、6 条已过期、0 条进行中、0 条旧版待审批；未修改任何 Keycloak Client 或中央用户数据。
- `log.kai.com` 生产文件 SHA-256 为 `965c4e2d2aad21901ed58718eb88189c0a18c9a74dfce2050a10d03b3be82af9`。回滚点：`/data/paddi/backups/kai-enrollment-approval-ui-20260804T164232Z`（数据库与原 1.2.0）和 `/data/paddi/backups/kai-enrollment-status-ui-20260804T164847Z`（1.2.1 与指南）。

## 2026-08-05 首页已接入站点小时同步

- `kai-connected-sites-refresh.timer` 每个整点从中央 `managed_sites` 读取 `status='active'` 的站点并原子更新 `connected-sites.json`；timer 启用持久补跑，首次部署已立即执行。
- 对外 JSON 只包含站点 HTTPS origin 和生成时间，不包含 Client ID、站长、用户统计、Token、Secret 或数据库连接信息；JSON 同源读取并单独使用 60 秒缓存。
- 首页卡片由 JSON 安全创建 DOM，不使用远端 HTML；未知站点使用域名前缀作为降级名称。获取失败或数据无效时保留四站内置列表并显示同步失败状态。
- 生产数据当前为 6 个有效站点：Mandow、PMAI、2027、Paddi、TalentSift、HiPaddi。Chrome 1440×1200 与 390×1000 实测均显示 6 张卡片，移动端保持两列且卡片区域没有横向溢出。
- 同步服务首次执行成功，并于 17:00 UTC 由 timer 自动完成第二次刷新；下一次已排到 18:00 UTC。公开 JSON 返回 200，CSP 已允许同源 fetch；回滚备份位于 `/data/paddi/backups/log-connected-sites-hourly-20260804T165514Z`。

## 2026-08-05 Onboard Lab 未接入基线

- `onboard-lab.kai.com` 的 DNS 经 AWS 负载均衡到达当前服务器；在专属虚拟主机创建前曾命中默认规则并错误跳到 `id.kai.com/admin/`，现已用精确 `server_name` 隔离。
- 真实公网验收：首页、模型广场、控制台、旧登录页、旧注册页和健康检查均返回 200 且无身份中心跳转；`/api/me` 返回 401。
- 基线包含公开首页/模型页、应由接入任务保护的控制台和全部原始登录/注册入口，不含 KAI 网关、OIDC Client、真实账号或用户数据。
- 响应使用 `no-store`、`noindex`、CSP、DENY framing 等基线安全头；Nginx 配置测试通过。回滚点：`/data/paddi/backups/onboard-lab-vhost-20260805T030752Z`。

## 2026-08-05 Realm 邮箱验证与找回密码

- Keycloak 版本：26.3.1；Realm：`kai`。
- Zoho SMTP 已通过 `smtp.zoho.com:587` STARTTLS 认证和测试投递；生产 Realm 中 `smtpServer` 已回读确认，凭据未写入 Git。
- `verifyEmail=true`、`resetPasswordAllowed=true`、`VERIFY_EMAIL enabled=true`。
- 注册页保留邮箱与密码字段，不再要求单独用户名；登录页同时保留 Passkey、密码、注册和忘记密码入口。
- Reset Credentials 中的 `Reset - Conditional OTP` 已设为 `DISABLED`，找回密码不会要求安装或重配 Authenticator App。
- Founder 账号已有邮箱且为已验证状态；启用前备份：`/data/paddi/backups/keycloak-email-verification-20260805T045607Z`。
