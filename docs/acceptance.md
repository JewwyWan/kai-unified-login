# 上线验收清单

## 站点维护者接入

- [ ] 安装包 SHA-256 与指导页公布值一致。
- [ ] `request` 只输出 `REQUEST_ID` 和不含秘密的 `APPROVAL_URL`。
- [ ] 非 `kai-enroll:admin` 用户无法审批。
- [ ] 审批后 `complete` 只能成功一次。
- [ ] 目标机 Secret 文件权限为 `0600`。
- [ ] Gateway 健康，未登录网页返回 KAI 登录跳转。
- [ ] 原应用无可从公网绕过 Gateway 的地址。
- [ ] 客户端伪造的 `X-KAI-*` 不会到达原应用。
- [ ] New API 的 `/v1/*` 和既有 API Token 不受影响。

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
- Enrollment Service 单元/安全测试：4 项通过。
- Native OIDC 异机创建、审批、一次性领取：通过。
- Gateway 异机创建、审批、启动、保护页跳转：通过。
- 匿名注册表单、普通用户创建、强制进入 Passkey 注册步骤：通过。
- 真实设备的新游客 Passkey 注册与最终回跳：需人工执行最后一项验收。

