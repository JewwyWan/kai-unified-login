import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import { isIP } from 'node:net';

const CLIENT_ID = /^[a-z0-9][a-z0-9-]{1,50}$/;
const CALLBACK_PATH = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,199}$/;
const KAI_SITE_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+kai\.com$/;
const OWNER_USERNAME = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const REQUEST_ID = /^[a-f0-9-]{36}$/;

const IPV4_BLOCKED_CIDRS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.31.196.0', 24],
  ['192.52.193.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['192.175.48.0', 24],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

const IPV6_BLOCKED_CIDRS = [
  ['::', 128],
  ['::1', 128],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001:db8::', 32],
  ['fc00::', 7],
  ['fe80::', 10],
  ['ff00::', 8],
];

function ipv4Number(address) {
  const parts = String(address).split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null;
    value = ((value << 8) | Number(part)) >>> 0;
  }
  return value;
}

function ipv6Number(address) {
  let input = String(address).toLowerCase().split('%', 1)[0];
  if (input.includes('.')) {
    const pivot = input.lastIndexOf(':');
    const embedded = ipv4Number(input.slice(pivot + 1));
    if (pivot < 0 || embedded === null) return null;
    input = `${input.slice(0, pivot)}:${(embedded >>> 16).toString(16)}:${(embedded & 0xffff).toString(16)}`;
  }
  const halves = input.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8 || groups.some(group => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return groups.reduce((value, group) => (value << 16n) | BigInt(`0x${group}`), 0n);
}

function inCidr(value, network, prefix, bits) {
  const shift = BigInt(bits - prefix);
  return (value >> shift) === (network >> shift);
}

function ipv4IsPublic(address) {
  const value = ipv4Number(address);
  if (value === null) return false;
  return !IPV4_BLOCKED_CIDRS.some(([network, prefix]) => {
    const base = ipv4Number(network);
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (value & mask) === (base & mask);
  });
}

export function normalizeOwnerUsername(value, { required = false } = {}) {
  const username = String(value || '').trim().toLowerCase();
  if (!username && !required) return '';
  if (!OWNER_USERNAME.test(username)) {
    throw new Error('站长 KAI 用户名格式无效');
  }
  return username;
}

export function normalizeEnrollmentRequest(input) {
  const mode = String(input?.mode || '');
  const clientId = String(input?.clientId || '').trim();
  const callbackPath = String(input?.callbackPath || '').trim();
  const claimHash = String(input?.claimHash || '').toLowerCase();
  const ownerUsername = normalizeOwnerUsername(input?.ownerUsername, { required: true });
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
    ownerUsername,
  };
}

export function domainVerificationPath(requestId) {
  const id = String(requestId || '');
  if (!REQUEST_ID.test(id)) throw new Error('request-id 格式无效');
  return `/.well-known/kai-enroll/${id}`;
}

export function domainVerificationToken(key, request) {
  return createHmac('sha256', key)
    .update('kai-enroll:domain-proof:v1\0')
    .update(String(request.id || ''))
    .update('\0')
    .update(String(request.app_origin || request.appOrigin || ''))
    .update('\0')
    .update(String(request.claim_hash || request.claimHash || ''))
    .digest('base64url');
}

export function domainVerificationMatches(key, request, token) {
  const expected = Buffer.from(domainVerificationToken(key, request));
  const actual = Buffer.from(String(token || ''));
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function isPublicAddress(address) {
  const family = isIP(String(address || ''));
  if (!family) return false;
  if (family === 4) return ipv4IsPublic(address);
  const value = ipv6Number(address);
  if (value === null) return false;
  const mappedPrefix = ipv6Number('::ffff:0:0');
  if (inCidr(value, mappedPrefix, 96, 128)) {
    return ipv4IsPublic([
      Number((value >> 24n) & 255n),
      Number((value >> 16n) & 255n),
      Number((value >> 8n) & 255n),
      Number(value & 255n),
    ].join('.'));
  }
  return !IPV6_BLOCKED_CIDRS.some(([network, prefix]) => (
    inCidr(value, ipv6Number(network), prefix, 128)
  ));
}

export function requirePublicDnsAddresses(records) {
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error('站点域名没有解析地址');
  }
  if (records.length > 16) {
    throw new Error('站点域名解析地址过多');
  }
  const normalized = records.map(record => ({
    address: String(record?.address || ''),
    family: Number(record?.family),
  }));
  if (normalized.some(record => ![4, 6].includes(record.family) || !isPublicAddress(record.address))) {
    throw new Error('站点域名包含非公网地址');
  }
  return [...new Map(normalized.map(record => [`${record.family}:${record.address}`, record])).values()];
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
  const profileValue = key => {
    const raw = String(headers?.[`x-kai-${key}`] || '').slice(0, 512);
    if (headers?.[`x-kai-${key}-encoding`] !== 'percent-utf8') return raw;
    try {
      return decodeURIComponent(raw);
    } catch {
      return '';
    }
  };
  let username = '';
  if (authenticated) {
    try {
      username = normalizeOwnerUsername(profileValue('username'));
    } catch {
      username = '';
    }
  }
  return {
    authenticated,
    admin: authenticated && roles.includes('admin'),
    issuer,
    subject,
    roles,
    username,
    name: authenticated ? profileValue('name').slice(0, 200) : '',
    email: authenticated ? profileValue('email').slice(0, 320) : '',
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
