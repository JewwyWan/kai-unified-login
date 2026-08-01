# 上线验收清单

## 站点维护者接入

- [ ] 安装包 SHA-256 与指导页公布值一致。
- [ ] `request` 输出 `REQUEST_ID`、精确 `VERIFICATION_PATH/TOKEN` 和只读 `STATUS_URL`，不输出 claim token 或 Client Secret。
- [ ] DNS 任一地址为私网、loopback、链路本地、保留或文档地址时整次验证失败。
- [ ] TLS 证书按原域名校验；证明拉取不跟随重定向，并限制超时和响应体。
- [ ] 正确证明只自动开通一次；并发 verify 不会重复创建 Client。
- [ ] 错误 claim token 不能 verify 或 consume。
- [ ] 审批后 `complete` 只能成功一次。
- [ ] 状态页依次显示已提交、验证域名、自动开通和已完成；失败、过期有明确结果。
- [ ] 目标机 Secret 文件权限为 `0600`。
- [ ] Gateway 健康，未登录网页返回 KAI 登录跳转。
- [ ] 原应用无可从公网绕过 Gateway 的地址。
- [ ] 客户端伪造的 `X-KAI-*` 不会到达原应用。
- [ ] New API 的 `/v1/*` 和既有 API Token 不受影响。
- [ ] 普通站长只能看到自己名下站点；Founder 能看全部并转移 owner。
- [ ] 普通用户不能通过伪造 `X-KAI-*` 获得 Founder 权限。
- [ ] 错误统计 Token 返回 401；正确 Token 对用户去重并累计登录次数。
- [ ] 未配置统计的站点显示未知/未配置，不显示成真实 `0`。

## 新游客注册与访问

- [ ] 使用未登录、没有旧 Cookie 的真实设备打开目标站。
- [ ] 自动跳转到 `id.kai.com`。
- [ ] “Register” 可创建新的普通 KAI Account。
- [ ] 注册过程中必须创建 Passkey。
- [ ] 完成后回到最初访问的目标站。
- [ ] `/api/me` 中 `iss + sub` 稳定，用户默认为普通 `user`。
- [ ] 新游客不能自行获得 `admin` 或 Root。
- [ ] 退出后目标站会话失效；再次登录可使用刚创建的 Passkey。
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
- 匿名注册表单、普通用户创建、强制进入 Passkey 注册步骤：通过。
- 真实设备的新游客 Passkey 注册与最终回跳：需人工执行最后一项验收。

## 2026-08-01 v1.3.6 生产验收记录

- Enrollment Service 单元/安全测试：18 项通过；Login Kit 单元/安全测试：15 项通过。
- `2027.kai.com` 真实受控域名自动接入：提交、域名证明、自动创建 Keycloak Client、一次性领取 Native OIDC 配置全部通过；测试 Client、申请、配置和证明路径已清理。
- 登录统计上报：错误站点令牌返回 401；正确令牌连续上报两次返回 204；同一匿名用户聚合为 1 人、2 次登录。
- 身份边界：公网伪造 `X-KAI-*` 不能进入中央管理页或站点 `/api/me`。
- 线上容器：中央 Broker/Gateway 与 `pmai`、`paddi`、`2027` 三个站点网关均为 healthy，网关镜像统一为 v1.3.6。
- 线上链接：`pmai.kai.com`、`paddi.kai.com`、`2027.kai.com`、`talentsift.kai.com` 登录入口均可达，并已显示在 `log.kai.com` 首页卡片。
- v1.3.6 安装包 SHA-256：`9576942bb707ff682966f4b35c2e2258df7df093404ee282ed5d40218fa819ca`；生产下载与指南公布值一致。
- 真实新用户 Passkey 注册和站长本人首次进入管理页仍需要由持有 Passkey 的人员完成交互式浏览器验收。
