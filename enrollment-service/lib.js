import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';

const CLIENT_ID = /^[a-z0-9][a-z0-9-]{1,50}$/;
const CALLBACK_PATH = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,199}$/;
const KAI_SITE_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+kai\.com$/;

export function normalizeEnrollmentRequest(input) {
  const mode = String(input?.mode || '');
  const clientId = String(input?.clientId || '').trim();
  const callbackPath = String(input?.callbackPath || '').trim();
  const claimHash = String(input?.claimHash || '').toLowerCase();
  if (!['gateway', 'native'].includes(mode)) throw new Error('mode 只能是 gateway 或 native');
  if (!CLIENT_ID.test(clientId)) throw new Error('Client ID 格式无效');
  if (!/^[a-f0-9]{64}$/.test(claimHash)) throw new Error('领取凭据摘要无效');

  let origin;
  try {
    origin = new URL(String(input?.appOrigin || ''));
  } catch {
    throw new Error('站点公网地址无效');
  }
  if (
    origin.protocol !== 'https:'
    || !KAI_SITE_HOST.test(origin.hostname)
    || origin.hostname === 'id.kai.com'
    || origin.port
    || origin.pathname !== '/'
    || origin.search
    || origin.hash
    || origin.username
    || origin.password
  ) {
    throw new Error('站点必须是纯 https://*.kai.com 地址');
  }
  if (!CALLBACK_PATH.test(callbackPath) || callbackPath.startsWith('//') || callbackPath.includes('\\')) {
    throw new Error('OIDC 回调路径无效');
  }
  if (mode === 'gateway' && callbackPath !== '/auth/callback') {
    throw new Error('登录网关回调必须是 /auth/callback');
  }
  return {
    mode,
    clientId,
    appOrigin: origin.origin,
    callbackPath,
    claimHash,
  };
}

export function clientRepresentation(request) {
  const { mode, clientId, appOrigin, callbackPath } = request;
  const callback = `${appOrigin}${callbackPath}`;
  const attributes = {
    'pkce.code.challenge.method': 'S256',
    'post.logout.redirect.uris': mode === 'gateway'
      ? `${appOrigin}/auth/logged-out`
      : `${appOrigin}/`,
    'oauth2.device.authorization.grant.enabled': 'false',
    'oidc.ciba.grant.enabled': 'false',
  };
  if (mode === 'gateway') {
    attributes['backchannel.logout.url'] = `${appOrigin}/auth/backchannel-logout`;
    attributes['backchannel.logout.session.required'] = 'true';
  }
  return {
    clientId,
    name: `KAI remote ${mode}: ${clientId}`,
    enabled: true,
    protocol: 'openid-connect',
    clientAuthenticatorType: 'client-secret',
    standardFlowEnabled: true,
    implicitFlowEnabled: false,
    directAccessGrantsEnabled: false,
    serviceAccountsEnabled: false,
    publicClient: false,
    frontchannelLogout: false,
    rootUrl: appOrigin,
    baseUrl: appOrigin,
    redirectUris: [callback],
    webOrigins: [appOrigin],
    attributes,
    defaultClientScopes: ['web-origins', 'acr', 'roles', 'profile', 'email'],
    optionalClientScopes: [],
  };
}

export function enrollmentActor(headers, expectedIssuer) {
  const issuer = String(headers?.['x-kai-issuer'] || '');
  const subject = String(headers?.['x-kai-subject'] || '').trim();
  const roles = [...new Set(
    String(headers?.['x-kai-roles'] || '')
      .split(',')
      .map(value => value.trim())
      .filter(Boolean),
  )];
  const authenticated = issuer === expectedIssuer && Boolean(subject);
  return {
    authenticated,
    admin: authenticated && roles.includes('admin'),
    issuer,
    subject,
    roles,
  };
}

export function hashClaimToken(token) {
  return createHash('sha256').update(String(token || '')).digest('hex');
}

export function claimMatches(expectedHex, token) {
  const expected = Buffer.from(String(expectedHex || ''), 'hex');
  const actual = Buffer.from(hashClaimToken(token), 'hex');
  return expected.length === 32 && actual.length === 32 && timingSafeEqual(expected, actual);
}

export function approvalCsrfToken(key, requestId) {
  return createHmac('sha256', key)
    .update(`kai-enroll:approval:${String(requestId || '')}`)
    .digest('base64url');
}

export function approvalCsrfMatches(key, requestId, token) {
  const expected = Buffer.from(approvalCsrfToken(key, requestId));
  const actual = Buffer.from(String(token || ''));
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function encryptionKey(base64) {
  const key = Buffer.from(String(base64 || ''), 'base64');
  if (key.length !== 32) throw new Error('ENROLLMENT_MASTER_KEY 必须是 32 字节 Base64');
  return key;
}

export function encryptJson(value, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(value), 'utf8'),
    cipher.final(),
  ]);
  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url');
}

export function decryptJson(value, key) {
  const packed = Buffer.from(String(value || ''), 'base64url');
  if (packed.length < 29) throw new Error('加密配置无效');
  const iv = packed.subarray(0, 12);
  const tag = packed.subarray(12, 28);
  const ciphertext = packed.subarray(28);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8'));
}

export function html(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
