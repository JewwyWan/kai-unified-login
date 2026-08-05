import { readFile } from 'node:fs/promises';

const inputPath = process.argv[2];
const path = inputPath || new URL('../keycloak/import/kai-realm.json', import.meta.url);
const templateMode = !inputPath;
const text = await readFile(path, 'utf8');

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function same(actual, expected, message) {
  assert(JSON.stringify(actual) === JSON.stringify(expected), message);
}

const placeholders = [...text.matchAll(/\$\{([^}]+)\}/g)].map(match => match[1]);
if (templateMode) {
  const allowed = new Set([
    'TALENTSIFT_CLIENT_SECRET',
    'TALENTSIFT_ORIGIN',
    'SMTP_HOST',
    'SMTP_PORT',
    'SMTP_FROM',
    'SMTP_FROM_DISPLAY_NAME',
    'SMTP_USER',
    'SMTP_PASSWORD',
    'SMTP_STARTTLS',
    'SMTP_SSL'
  ]);
  assert(placeholders.every(name => allowed.has(name)), 'Realm 模板包含未知占位符');
} else {
  assert(placeholders.length === 0, '渲染后的 Realm 文件仍包含占位符');
}

const realm = JSON.parse(text);
const profile = JSON.parse(await readFile(new URL('../keycloak/user-profile/kai-user-profile.json', import.meta.url), 'utf8'));
assert(realm.realm === 'kai', 'Realm 必须为 kai');
assert(realm.enabled === true, 'Realm 必须启用');
assert(realm.registrationAllowed === true, '必须开放受控公共注册');
assert(realm.loginWithEmailAllowed === true, '必须允许使用邮箱或用户名登录');
assert(realm.registrationEmailAsUsername === true, '新用户必须使用邮箱和密码注册，不得再强制单独填写用户名');
assert(realm.duplicateEmailsAllowed === false, '注册邮箱必须唯一');
assert(realm.webAuthnPolicyPasswordlessPasskeysEnabled === true, '必须启用 Keycloak 26.3.1 官方 Passkey 登录页集成');
assert(realm.resetPasswordAllowed === true, 'SMTP 上线后必须开放邮箱密码重置');
assert(realm.verifyEmail === true, 'SMTP 上线后必须强制邮箱验证');
assert(realm.sslRequired === 'external', '外部访问必须使用 TLS');

const smtp = realm.smtpServer || {};
assert(smtp.auth === 'true', 'SMTP 必须要求认证');
if (templateMode) {
  for (const key of ['host', 'port', 'from', 'fromDisplayName', 'user', 'password']) {
    const placeholder = key === 'fromDisplayName' ? 'SMTP_FROM_DISPLAY_NAME' : `SMTP_${key.toUpperCase()}`;
    assert(smtp[key] === `\${${placeholder}}`, `SMTP 模板字段 ${key} 未使用受控占位符`);
  }
  assert(smtp.starttls === '${SMTP_STARTTLS}' && smtp.ssl === '${SMTP_SSL}', 'SMTP 加密开关必须使用受控占位符');
} else {
  assert(smtp.starttls === 'true' && smtp.ssl === 'false', 'SMTP 必须使用 587 STARTTLS，不能同时开启隐式 SSL');
  assert(typeof smtp.host === 'string' && smtp.host.length > 0, 'SMTP host 不能为空');
  assert(smtp.port === '587', 'SMTP 端口必须为 587');
  assert(typeof smtp.from === 'string' && smtp.from.includes('@'), 'SMTP 发件地址无效');
  assert(smtp.user === smtp.from, 'Zoho SMTP 用户名必须与发件地址一致');
  assert(typeof smtp.password === 'string' && smtp.password.length >= 8, 'SMTP 凭据缺失');
}

const profileAttributes = new Map((profile.attributes || []).map(attribute => [attribute.name, attribute]));
assert(profileAttributes.get('email')?.required?.roles?.includes('user'), 'User Profile 必须要求普通用户填写邮箱');
for (const name of ['firstName', 'lastName']) {
  assert(profileAttributes.has(name), `User Profile 缺少 ${name}`);
  assert(profileAttributes.get(name).required === undefined, `User Profile 不得强制填写 ${name}`);
}

const passwordPolicy = 'length(12) and upperCase(1) and lowerCase(1) and digits(1) and specialChars(1) and notUsername and notEmail and passwordHistory(5)';
assert(realm.passwordPolicy === passwordPolicy, '密码策略与生产基线不一致');
for (const [field, expected] of Object.entries({
  bruteForceProtected: true,
  permanentLockout: false,
  maxFailureWaitSeconds: 900,
  waitIncrementSeconds: 60,
  failureFactor: 10
})) {
  assert(realm[field] === expected, `爆破防护字段 ${field} 配置不正确`);
}

const client = realm.clients?.find(item => item.clientId === 'talentsift');
assert(client, '缺少 talentsift client');
assert(client.enabled === true, 'TalentSift client 必须启用');
assert(client.clientAuthenticatorType === 'client-secret' && client.publicClient === false, 'TalentSift 必须使用 confidential client');
assert(client.standardFlowEnabled === true, 'TalentSift 必须启用 Authorization Code flow');
for (const field of ['implicitFlowEnabled', 'directAccessGrantsEnabled', 'serviceAccountsEnabled']) {
  assert(client[field] === false, `TalentSift ${field} 必须禁用`);
}
assert(client.frontchannelLogout === false, 'TalentSift 不得依赖 front-channel logout');
assert(client.attributes?.['pkce.code.challenge.method'] === 'S256', 'TalentSift 必须强制 PKCE S256');
assert(client.attributes?.['oauth2.device.authorization.grant.enabled'] === 'false', 'TalentSift device grant 必须禁用');
assert(client.attributes?.['oidc.ciba.grant.enabled'] === 'false', 'TalentSift CIBA 必须禁用');

const origin = templateMode ? '${TALENTSIFT_ORIGIN}' : client.rootUrl;
if (templateMode) {
  assert(client.secret === '${TALENTSIFT_CLIENT_SECRET}', '模板必须仅使用 TalentSift secret 占位符');
} else {
  assert(typeof client.secret === 'string' && client.secret.length >= 32, '渲染后的 TalentSift secret 长度不足');
  const parsedOrigin = new URL(origin);
  assert(parsedOrigin.protocol === 'https:' && parsedOrigin.origin === origin, 'TalentSift origin 必须是无路径的 HTTPS origin');
}
assert(client.rootUrl === origin && client.baseUrl === origin, 'TalentSift rootUrl/baseUrl 必须精确等于 origin');
same(client.redirectUris, [`${origin}/auth/callback`], 'TalentSift callback 必须是唯一精确地址');
same(client.webOrigins, [origin], 'TalentSift web origin 必须是唯一精确地址');
assert(client.attributes?.['post.logout.redirect.uris'] === `${origin}/auth/logged-out`, 'TalentSift post logout 地址不精确');
assert(client.attributes?.['backchannel.logout.url'] === `${origin}/auth/backchannel-logout`, 'TalentSift backchannel logout 地址不精确');
assert(client.attributes?.['backchannel.logout.session.required'] === 'true', 'TalentSift backchannel logout 必须携带会话');
const endpointValues = [
  ...client.redirectUris,
  ...client.webOrigins,
  client.attributes['post.logout.redirect.uris'],
  client.attributes['backchannel.logout.url']
];
assert(endpointValues.every(value => !value.includes('*')), 'TalentSift 回调、Origin 和退出地址不得使用通配符');

const actionSpecs = [
  ['CONFIGURE_TOTP', false, false, 10],
  ['webauthn-register-passwordless', true, false, 20],
  ['UPDATE_PASSWORD', true, false, 30],
  ['VERIFY_EMAIL', true, false, 50],
  ['delete_account', true, false, 60],
  ['CONFIGURE_RECOVERY_AUTHN_CODES', false, false, 120]
];
const actions = new Map((realm.requiredActions || []).map(action => [action.alias, action]));
assert(actions.size === (realm.requiredActions || []).length, 'Required Action alias 重复');
for (const [alias, enabled, defaultAction, priority] of actionSpecs) {
  const action = actions.get(alias);
  assert(action, `缺少 Required Action: ${alias}`);
  assert(action.providerId === alias && action.enabled === enabled, `${alias} provider 或启用状态不正确`);
  assert(action.defaultAction === defaultAction && action.priority === priority, `${alias} 默认状态或优先级不正确`);
}

const flows = realm.authenticationFlows || [];
const flowMap = new Map(flows.map(flow => [flow.alias, flow]));
assert(flowMap.size === flows.length, 'Authentication Flow alias 重复');
for (const flow of flows) {
  const priorities = (flow.authenticationExecutions || []).map(execution => execution.priority);
  assert(new Set(priorities).size === priorities.length, `${flow.alias} execution priority 重复`);
  assert(priorities.every((priority, index) => index === 0 || priorities[index - 1] < priority), `${flow.alias} execution 未按 priority 排序`);
  for (const execution of flow.authenticationExecutions || []) {
    if (execution.flowAlias) assert(flowMap.has(execution.flowAlias), `${flow.alias} 引用了不存在的子流程 ${execution.flowAlias}`);
  }
}

function checkFlow(alias, topLevel, specs) {
  const flow = flowMap.get(alias);
  assert(flow, `缺少认证流程 ${alias}`);
  assert(flow.topLevel === topLevel && flow.builtIn === false, `${alias} 层级或 builtIn 状态不正确`);
  assert(flow.authenticationExecutions?.length === specs.length, `${alias} execution 数量不正确`);
  specs.forEach((spec, index) => {
    const execution = flow.authenticationExecutions[index];
    const [authenticator, requirement, priority, flowAlias = null, configAlias = null] = spec;
    assert((execution.authenticator || null) === authenticator, `${alias}[${index}] authenticator 不正确`);
    assert(execution.requirement === requirement && execution.priority === priority, `${alias}[${index}] requirement/priority 不正确`);
    assert((execution.flowAlias || null) === flowAlias, `${alias}[${index}] flowAlias 不正确`);
    assert((execution.authenticatorConfig || null) === configAlias, `${alias}[${index}] authenticatorConfig 不正确`);
  });
}

checkFlow('KAI Passkey Browser', true, [
  ['auth-cookie', 'ALTERNATIVE', 10],
  ['webauthn-authenticator-passwordless', 'ALTERNATIVE', 20]
]);
checkFlow('KAI Integrated Passkey Password Browser 20260804', true, [
  ['auth-cookie', 'ALTERNATIVE', 10],
  [null, 'ALTERNATIVE', 20, 'KAI Integrated Passkey Password Forms 20260804']
]);
checkFlow('KAI Integrated Passkey Password Forms 20260804', false, [
  ['auth-username-password-form', 'REQUIRED', 10]
]);
checkFlow('KAI Passkey Password Browser 20260803', true, [
  ['auth-cookie', 'ALTERNATIVE', 10],
  [null, 'ALTERNATIVE', 20, 'KAI Passkey Password Forms 20260803']
]);
checkFlow('KAI Passkey Password Forms 20260803', false, [
  ['auth-username-form', 'REQUIRED', 10],
  [null, 'REQUIRED', 20, 'KAI Passkey Password Authentication 20260803']
]);
checkFlow('KAI Passkey Password Authentication 20260803', false, [
  ['webauthn-authenticator-passwordless', 'ALTERNATIVE', 10],
  [null, 'ALTERNATIVE', 20, 'KAI Password Authentication 20260803']
]);
checkFlow('KAI Password Authentication 20260803', false, [
  ['auth-password-form', 'REQUIRED', 10]
]);
checkFlow('KAI Passkey Registration', true, [
  ['registration-page-form', 'REQUIRED', 10, 'KAI Passkey Registration registration form']
]);
checkFlow('KAI Passkey Registration registration form', false, [
  ['registration-user-creation', 'REQUIRED', 20],
  ['registration-password-action', 'REQUIRED', 50],
  ['registration-recaptcha-action', 'DISABLED', 60],
  ['registration-terms-and-conditions', 'DISABLED', 70]
]);

assert(realm.browserFlow === 'KAI Integrated Passkey Password Browser 20260804', 'Realm 全局 browserFlow 必须绑定单次 Passkey/密码双路径');
assert(realm.registrationFlow === 'KAI Passkey Registration', '注册流程绑定不正确');
for (const item of realm.clients || []) {
  const override = item.authenticationFlowBindingOverrides?.browser;
  assert(!override, `${item.clientId} 不得设置特殊 Browser Flow Override，必须继承 Realm 全局双路径`);
}

const forbiddenAuthenticators = new Set(['auth-otp-form', 'auth-recovery-authn-code-form']);
for (const flow of flows) {
  for (const execution of flow.authenticationExecutions || []) {
    assert(!forbiddenAuthenticators.has(execution.authenticator), `${flow.alias} 不得强制 OTP 或恢复码`);
  }
}
for (const alias of ['KAI Hybrid Password OTP 20260803', 'KAI Hybrid Configured 2FA 20260803', 'KAI Hybrid OTP Bootstrap 20260803']) {
  assert(!flowMap.has(alias), `不得保留旧的强制第二因素流程 ${alias}`);
}
assert(!(realm.authenticatorConfig || []).some(config => config.alias === 'kai-hybrid-no-2fa-20260803'), '不得保留 OTP bootstrap 配置');

console.log(`realm valid (${templateMode ? 'template' : 'rendered'})`);
