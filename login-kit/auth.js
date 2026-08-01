import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import * as oidc from 'openid-client';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { PostgresAuthStore } from './auth-store.js';

function positiveInteger(value, fallback) {
  const parsed = Number.parseInt(value, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function normalizedBasePath(value) {
  const path = String(value || '').trim();
  if (!path) return '';
  if (
    !path.startsWith('/')
    || path.startsWith('//')
    || path.endsWith('/')
    || path.includes('\\')
    || path.includes('?')
    || path.includes('#')
  ) {
    throw new Error('AUTH_BASE_PATH 必须是空值或不以 / 结尾的绝对路径');
  }
  return path;
}

function normalizedCookieName(value, secure) {
  const fallback = secure ? '__Host-kai_session' : 'kai_session';
  const name = String(value || fallback).trim();
  if (!/^(?:__Host-|__Secure-)?[A-Za-z0-9_-]{1,80}$/.test(name)) {
    throw new Error('AUTH_COOKIE_NAME 格式无效');
  }
  if (!secure && name.startsWith('__Host-')) {
    throw new Error('非 Secure Cookie 不能使用 __Host- 前缀');
  }
  return name;
}

function base64url(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function safeEqual(left, right) {
  const a = Buffer.from(String(left || ''));
  const b = Buffer.from(String(right || ''));
  return a.length === b.length && timingSafeEqual(a, b);
}

function parseCookies(header) {
  const cookies = new Map();
  for (const part of String(header || '').split(';')) {
    const index = part.indexOf('=');
    if (index <= 0) continue;
    try {
      cookies.set(part.slice(0, index).trim(), decodeURIComponent(part.slice(index + 1).trim()));
    } catch {
      // Ignore malformed cookies.
    }
  }
  return cookies;
}

export function clientRoles(claims, clientId) {
  const values = claims?.resource_access?.[clientId]?.roles;
  return Array.isArray(values)
    ? [...new Set(values.filter(value => typeof value === 'string'))]
    : [];
}

export function siteRoles(claims, clientId) {
  const assigned = clientRoles(claims, clientId)
    .filter(role => role === 'user' || role === 'admin');
  return [...new Set(['user', ...assigned])];
}

export function principalKey(owner) {
  return createHash('sha256').update(JSON.stringify([owner.iss, owner.sub])).digest('base64url');
}

export class AuthError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'AuthError';
    this.status = status;
    this.code = code;
  }
}

export class AuthService {
  constructor({
    issuer,
    clientId,
    clientSecret,
    appOrigin,
    basePath = '',
    cookieName,
    store,
    accessPolicy = 'authenticated',
    requiredRoles = ['user', 'admin'],
    cookieSecure = true,
    idleTtlMs = 1_800_000,
    absoluteTtlMs = 28_800_000,
    transactionTtlMs = 600_000,
  }) {
    if (!issuer || !clientId || !clientSecret || !appOrigin || !store) {
      throw new Error('OIDC 与持久会话配置不完整');
    }
    const origin = new URL(appOrigin);
    if (origin.pathname !== '/' || origin.search || origin.hash) {
      throw new Error('APP_ORIGIN 必须是纯 origin');
    }
    if (cookieSecure && origin.protocol !== 'https:') {
      throw new Error('生产会话要求 HTTPS APP_ORIGIN');
    }
    if (!['authenticated', 'roles'].includes(accessPolicy)) {
      throw new Error('ACCESS_POLICY 只能是 authenticated 或 roles');
    }
    if (accessPolicy === 'roles' && (!Array.isArray(requiredRoles) || !requiredRoles.length)) {
      throw new Error('REQUIRED_ROLES 至少需要一个角色');
    }
    this.issuer = issuer.replace(/\/$/, '');
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.appOrigin = origin.origin;
    this.basePath = normalizedBasePath(basePath);
    this.callbackUrl = `${origin.origin}${this.basePath}/auth/callback`;
    this.loggedOutUrl = `${origin.origin}${this.basePath}/auth/logged-out`;
    this.accessPolicy = accessPolicy;
    this.requiredRoles = new Set(requiredRoles);
    this.store = store;
    this.cookieSecure = cookieSecure;
    this.cookieName = normalizedCookieName(cookieName, cookieSecure);
    this.idleTtlMs = idleTtlMs;
    this.absoluteTtlMs = absoluteTtlMs;
    this.transactionTtlMs = transactionTtlMs;
    this.configuration = null;
    this.logoutJwks = null;
  }

  static async fromEnv(env = process.env) {
    const store = await new PostgresAuthStore({
      databaseUrl: env.AUTH_DATABASE_URL,
      databaseHost: env.AUTH_DB_HOST,
      databasePort: env.AUTH_DB_PORT,
      databaseName: env.AUTH_DB_NAME,
      databaseUser: env.AUTH_DB_USER,
      databasePassword: env.AUTH_DB_PASSWORD,
      sessionSecret: env.AUTH_SESSION_SECRET,
    }).init();
    return new AuthService({
      issuer: env.OIDC_ISSUER,
      clientId: env.OIDC_CLIENT_ID,
      clientSecret: env.OIDC_CLIENT_SECRET,
      appOrigin: env.APP_ORIGIN,
      basePath: env.AUTH_BASE_PATH,
      cookieName: env.AUTH_COOKIE_NAME,
      store,
      accessPolicy: env.ACCESS_POLICY || 'authenticated',
      requiredRoles: String(env.REQUIRED_ROLES || 'user,admin')
        .split(',')
        .map(value => value.trim())
        .filter(Boolean),
      cookieSecure: env.AUTH_COOKIE_SECURE !== 'false',
      idleTtlMs: positiveInteger(env.AUTH_IDLE_TTL_MS, 1_800_000),
      absoluteTtlMs: positiveInteger(env.AUTH_ABSOLUTE_TTL_MS, 28_800_000),
      transactionTtlMs: positiveInteger(env.AUTH_TRANSACTION_TTL_MS, 600_000),
    });
  }

  async init() {
    this.configuration = await oidc.discovery(
      new URL(this.issuer),
      this.clientId,
      this.clientSecret,
      oidc.ClientSecretBasic(this.clientSecret),
    );
    this.logoutJwks = createRemoteJWKSet(
      new URL(`${this.issuer}/protocol/openid-connect/certs`),
    );
    return this;
  }

  async cleanup() {
    await this.store.cleanup();
  }

  validateReturnTo(value) {
    const candidate = String(value || '/');
    if (!candidate.startsWith('/') || candidate.startsWith('//') || candidate.includes('\\')) return '/';
    try {
      const url = new URL(candidate, `${this.appOrigin}/`);
      return url.origin === this.appOrigin
        ? `${url.pathname}${url.search}${url.hash}`
        : '/';
    } catch {
      return '/';
    }
  }

  async login(returnTo = '/') {
    const state = base64url(randomBytes(32));
    const nonce = oidc.randomNonce();
    const codeVerifier = oidc.randomPKCECodeVerifier();
    const codeChallenge = await oidc.calculatePKCECodeChallenge(codeVerifier);
    const stateHash = createHash('sha256').update(state).digest('hex');
    await this.store.putTransaction(
      stateHash,
      { state, nonce, codeVerifier, returnTo: this.validateReturnTo(returnTo) },
      Date.now() + this.transactionTtlMs,
    );
    return oidc.buildAuthorizationUrl(this.configuration, {
      redirect_uri: this.callbackUrl,
      scope: 'openid profile email roles',
      response_type: 'code',
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state,
      nonce,
    }).href;
  }

  async callback(currentUrl) {
    const url = new URL(currentUrl);
    const suppliedState = url.searchParams.get('state');
    const stateHash = createHash('sha256').update(String(suppliedState || '')).digest('hex');
    const transaction = await this.store.consumeTransaction(stateHash);
    if (!transaction || !safeEqual(transaction.state, suppliedState)) {
      throw new AuthError(400, 'OIDC_STATE_INVALID', '登录状态已失效，请重新登录');
    }
    let tokens;
    try {
      tokens = await oidc.authorizationCodeGrant(this.configuration, url, {
        pkceCodeVerifier: transaction.codeVerifier,
        expectedState: transaction.state,
        expectedNonce: transaction.nonce,
        idTokenExpected: true,
      });
    } catch {
      throw new AuthError(401, 'OIDC_CALLBACK_INVALID', 'KAI 登录结果验证失败');
    }
    const claims = tokens.claims();
    if (!claims?.sub || claims.iss !== this.issuer) {
      throw new AuthError(401, 'OIDC_IDENTITY_INVALID', 'KAI 身份声明无效');
    }
    const assignedRoles = clientRoles(claims, this.clientId);
    if (
      this.accessPolicy === 'roles'
      && !assignedRoles.some(role => this.requiredRoles.has(role))
    ) {
      throw new AuthError(403, 'KAI_ROLE_FORBIDDEN', '该 KAI 账号尚未获得此站点权限');
    }
    const roles = siteRoles(claims, this.clientId);
    const token = base64url(randomBytes(32));
    const now = Date.now();
    await this.store.createSession({
      tokenHash: createHash('sha256').update(token).digest('hex'),
      owner: { iss: claims.iss, sub: claims.sub },
      sid: claims.sid || null,
      roles,
      profile: {
        name: claims.name || claims.preferred_username || claims.email || 'KAI 用户',
        preferred_username: claims.preferred_username || null,
        email: claims.email || null,
      },
      idToken: tokens.id_token,
      idleExpiresAt: now + this.idleTtlMs,
      absoluteExpiresAt: now + this.absoluteTtlMs,
    });
    return {
      token,
      returnTo: transaction.returnTo,
      userKey: principalKey({ iss: claims.iss, sub: claims.sub }),
    };
  }

  cookie(token) {
    const parts = [
      `${this.cookieName}=${encodeURIComponent(token)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${Math.floor(this.absoluteTtlMs / 1000)}`,
    ];
    if (this.cookieSecure) parts.push('Secure');
    return parts.join('; ');
  }

  clearCookie() {
    return `${this.cookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${this.cookieSecure ? '; Secure' : ''}`;
  }

  tokenHash(req) {
    const token = parseCookies(req.headers.cookie).get(this.cookieName);
    return token ? createHash('sha256').update(token).digest('hex') : null;
  }

  async authenticate(req) {
    const tokenHash = this.tokenHash(req);
    if (!tokenHash) throw new AuthError(401, 'AUTH_REQUIRED', '请先使用 KAI 账号登录');
    const row = await this.store.getSession(tokenHash, this.idleTtlMs);
    if (!row) throw new AuthError(401, 'SESSION_EXPIRED', '登录已过期，请重新登录');
    const owner = { iss: row.issuer, sub: row.subject };
    return {
      owner,
      key: principalKey(owner),
      sessionKey: tokenHash,
      profile: row.profile,
      roles: row.roles,
      sid: row.oidc_sid,
      idToken: row.id_token,
      tokenHash,
    };
  }

  async localLogout(req) {
    const tokenHash = this.tokenHash(req);
    return tokenHash ? this.store.deleteSession(tokenHash) : null;
  }

  async globalLogout(req) {
    const idToken = await this.localLogout(req);
    const state = base64url(randomBytes(24));
    return oidc.buildEndSessionUrl(this.configuration, {
      id_token_hint: idToken || undefined,
      post_logout_redirect_uri: this.loggedOutUrl,
      state,
    }).href;
  }

  async revokeByLogoutToken(logoutToken) {
    let claims;
    try {
      const verified = await jwtVerify(logoutToken, this.logoutJwks, {
        issuer: this.issuer,
        audience: this.clientId,
        maxTokenAge: '5 minutes',
      });
      claims = verified.payload;
    } catch {
      throw new AuthError(400, 'LOGOUT_TOKEN_INVALID', '注销令牌无效');
    }
    if (
      claims.events?.['http://schemas.openid.net/event/backchannel-logout'] === undefined
      || claims.nonce !== undefined
      || !claims.jti
    ) {
      throw new AuthError(400, 'LOGOUT_TOKEN_INVALID', '注销令牌声明无效');
    }
    const jtiHash = createHash('sha256').update(claims.jti).digest('hex');
    const accepted = await this.store.consumeLogoutJti(jtiHash, Date.now() + 10 * 60 * 1000);
    if (!accepted) throw new AuthError(400, 'LOGOUT_TOKEN_REPLAYED', '注销令牌已使用');
    if (claims.sid) return this.store.deleteBySid(this.issuer, claims.sid);
    if (claims.sub) return this.store.deleteBySubject(this.issuer, claims.sub);
    throw new AuthError(400, 'LOGOUT_TOKEN_INVALID', '注销令牌缺少会话标识');
  }

  assertTrustedOrigin(req) {
    if (!req.headers.origin || req.headers.origin !== this.appOrigin) {
      throw new AuthError(403, 'ORIGIN_FORBIDDEN', '请求来源不受信任');
    }
  }
}
