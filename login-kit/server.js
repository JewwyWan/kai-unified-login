import { createServer, request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { connect as netConnect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { AuthError, AuthService } from './auth.js';
import {
  identityHeaders,
  isPublicPath,
  matchesConfiguredPublicPath,
  proxyHeaders,
  publicPaths,
  wantsHtml,
} from './gateway-utils.js';

const HOST = process.env.HOST || '0.0.0.0';
const PORT = Number.parseInt(process.env.PORT || '3000', 10);
const UPSTREAM = new URL(process.env.UPSTREAM_ORIGIN || '');
const APP_ORIGIN = new URL(process.env.APP_ORIGIN || '');
const PUBLIC_PATHS = publicPaths(process.env.PUBLIC_PATHS);
const MAX_FORM_BYTES = 32 * 1024;
const MANAGEMENT_REPORT_URL = String(process.env.KAI_MANAGEMENT_REPORT_URL || '');
const MANAGEMENT_REPORT_TOKEN = String(process.env.KAI_MANAGEMENT_REPORT_TOKEN || '');

if (!['http:', 'https:'].includes(UPSTREAM.protocol) || UPSTREAM.pathname !== '/' || UPSTREAM.search || UPSTREAM.hash) {
  throw new Error('UPSTREAM_ORIGIN 必须是纯 HTTP(S) origin');
}
if (APP_ORIGIN.protocol !== 'https:' || APP_ORIGIN.pathname !== '/' || APP_ORIGIN.search || APP_ORIGIN.hash) {
  throw new Error('APP_ORIGIN 必须是纯 HTTPS origin');
}
if (Boolean(MANAGEMENT_REPORT_URL) !== Boolean(MANAGEMENT_REPORT_TOKEN)) {
  throw new Error('管理统计上报地址与凭据必须同时配置');
}
if (MANAGEMENT_REPORT_URL) {
  const reportUrl = new URL(MANAGEMENT_REPORT_URL);
  if (
    reportUrl.protocol !== 'https:'
    || reportUrl.origin !== 'https://id.kai.com'
    || reportUrl.pathname !== `/kai-enroll/api/sites/${encodeURIComponent(process.env.OIDC_CLIENT_ID || '')}/login-events`
    || reportUrl.search
    || reportUrl.hash
  ) {
    throw new Error('KAI_MANAGEMENT_REPORT_URL 不受信任');
  }
}

const auth = await AuthService.fromEnv().then(service => service.init());
const authRoute = path => `${auth.basePath}${path}`;

async function reportSuccessfulLogin(userKey) {
  if (!MANAGEMENT_REPORT_URL || !MANAGEMENT_REPORT_TOKEN) return;
  try {
    const response = await fetch(MANAGEMENT_REPORT_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${MANAGEMENT_REPORT_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ userKey }),
      signal: AbortSignal.timeout(4_000),
    });
    if (!response.ok) {
      console.error(JSON.stringify({ event: 'management_report_failed', status: response.status }));
    }
  } catch (error) {
    console.error(JSON.stringify({
      event: 'management_report_failed',
      code: error?.cause?.code || error?.code || 'REQUEST_FAILED',
    }));
  }
}

function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

function sendJson(res, status, body, headers = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(JSON.stringify(body));
}

function sendError(res, error) {
  const status = Number.isInteger(error?.status) ? error.status : 500;
  const code = error?.code || 'GATEWAY_ERROR';
  const message = error instanceof AuthError ? error.message : 'KAI 登录网关暂时不可用';
  sendJson(res, status, { error: { code, message } });
}

async function readForm(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_FORM_BYTES) throw new AuthError(413, 'FORM_TOO_LARGE', '请求内容过大');
    chunks.push(chunk);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

function redirect(res, location, cookie) {
  const headers = { Location: location, 'Cache-Control': 'no-store' };
  if (cookie) headers['Set-Cookie'] = cookie;
  res.writeHead(302, headers);
  res.end();
}

function logoutPage(res, profile) {
  const name = String(profile?.name || 'KAI 用户')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  });
  res.end(`<!doctype html><meta charset="utf-8"><title>退出 KAI</title>
<style>body{font:16px system-ui;max-width:560px;margin:15vh auto;padding:24px;color:#18202a}button,a{font:inherit;padding:10px 16px;margin-right:8px}</style>
<h1>退出 KAI</h1><p>当前账号：${name}</p>
<form method="post" action="${authRoute('/auth/logout/kai')}"><button type="submit">退出当前站点和 KAI</button><a href="${authRoute('/') || '/'}">取消</a></form>`);
}

function proxyHttp(req, res, session) {
  const target = new URL(req.url || '/', UPSTREAM);
  const transport = target.protocol === 'https:' ? httpsRequest : httpRequest;
  const upstreamReq = transport(target, {
    method: req.method,
    headers: proxyHeaders(req, UPSTREAM, session),
  }, upstreamRes => {
    const headers = { ...upstreamRes.headers };
    delete headers['content-security-policy-report-only'];
    if (Array.isArray(headers['set-cookie'])) {
      headers['set-cookie'] = headers['set-cookie'].filter(
        value => !/^(__Host-kai_session|kai_session)=/i.test(value),
      );
      if (!headers['set-cookie'].length) delete headers['set-cookie'];
    }
    res.writeHead(upstreamRes.statusCode || 502, headers);
    upstreamRes.pipe(res);
  });
  upstreamReq.on('error', error => {
    console.error(JSON.stringify({
      event: 'upstream_unavailable',
      code: error.code || 'UNKNOWN',
      host: UPSTREAM.hostname,
      port: Number(UPSTREAM.port || (UPSTREAM.protocol === 'https:' ? 443 : 80)),
    }));
    if (!res.headersSent) sendJson(res, 502, { error: { code: 'UPSTREAM_UNAVAILABLE', message: '业务服务暂时不可用' } });
    else res.destroy();
  });
  req.pipe(upstreamReq);
}

function websocketRequest(req, session) {
  const path = req.url || '/';
  const headers = proxyHeaders(req, UPSTREAM, session, { websocket: true });
  if (session) Object.assign(headers, identityHeaders(session));
  const lines = [`${req.method} ${path} HTTP/${req.httpVersion}`];
  for (const [name, value] of Object.entries(headers)) {
    if (Array.isArray(value)) for (const item of value) lines.push(`${name}: ${item}`);
    else lines.push(`${name}: ${value}`);
  }
  return `${lines.join('\r\n')}\r\n\r\n`;
}

const server = createServer(async (req, res) => {
  securityHeaders(res);
  let current;
  try {
    current = new URL(req.url || '/', APP_ORIGIN);
  } catch {
    sendJson(res, 400, { error: { code: 'INVALID_URL', message: '无效请求地址' } });
    return;
  }

  if (current.pathname === '/healthz' && req.method === 'GET') {
    sendJson(res, 200, { ok: true, service: 'kai-login-gateway' });
    return;
  }

  if (current.pathname === authRoute('/auth/login') && req.method === 'GET') {
    try {
      redirect(res, await auth.login(current.searchParams.get('return_to')));
    } catch (error) {
      sendError(res, error);
    }
    return;
  }

  if (current.pathname === authRoute('/auth/callback') && req.method === 'GET') {
    try {
      const result = await auth.callback(current);
      void reportSuccessfulLogin(result.userKey);
      redirect(res, result.returnTo, auth.cookie(result.token));
    } catch (error) {
      sendError(res, error);
    }
    return;
  }

  if (current.pathname === authRoute('/auth/logout') && req.method === 'POST') {
    try {
      auth.assertTrustedOrigin(req);
      await auth.localLogout(req);
      res.writeHead(204, { 'Set-Cookie': auth.clearCookie(), 'Cache-Control': 'no-store' });
      res.end();
    } catch (error) {
      sendError(res, error);
    }
    return;
  }

  if (current.pathname === authRoute('/auth/logout/kai') && req.method === 'GET') {
    try {
      logoutPage(res, (await auth.authenticate(req)).profile);
    } catch {
      redirect(
        res,
        `${authRoute('/auth/login')}?return_to=${encodeURIComponent(authRoute('/auth/logout/kai'))}`,
      );
    }
    return;
  }

  if (current.pathname === authRoute('/auth/logout/kai') && req.method === 'POST') {
    try {
      auth.assertTrustedOrigin(req);
      const location = await auth.globalLogout(req);
      redirect(res, location, auth.clearCookie());
    } catch (error) {
      sendError(res, error);
    }
    return;
  }

  if (current.pathname === authRoute('/auth/logged-out') && req.method === 'GET') {
    redirect(res, authRoute('/') || '/', auth.clearCookie());
    return;
  }

  if (current.pathname === authRoute('/auth/backchannel-logout') && req.method === 'POST') {
    try {
      const form = await readForm(req);
      await auth.revokeByLogoutToken(form.get('logout_token'));
      res.writeHead(204, { 'Cache-Control': 'no-store' });
      res.end();
    } catch (error) {
      sendError(res, error);
    }
    return;
  }

  if (current.pathname === authRoute('/api/me') && req.method === 'GET') {
    try {
      const session = await auth.authenticate(req);
      sendJson(res, 200, { authenticated: true, user: session.profile, roles: session.roles });
    } catch (error) {
      sendError(res, error);
    }
    return;
  }

  const configuredPublic = matchesConfiguredPublicPath(current.pathname, PUBLIC_PATHS);
  if (configuredPublic) {
    proxyHttp(req, res, null);
    return;
  }

  const builtInPath = current.pathname === authRoute('/api/me')
    || current.pathname.startsWith(`${authRoute('/auth')}/`);
  if (builtInPath || (!auth.basePath && isPublicPath(current.pathname))) {
    sendJson(res, 404, { error: { code: 'NOT_FOUND', message: 'not found' } });
    return;
  }

  try {
    const session = await auth.authenticate(req);
    proxyHttp(req, res, session);
  } catch (error) {
    if (error instanceof AuthError && wantsHtml(req)) {
      redirect(
        res,
        `${authRoute('/auth/login')}?return_to=${encodeURIComponent(`${current.pathname}${current.search}`)}`,
      );
    } else {
      sendError(res, error);
    }
  }
});

server.on('upgrade', async (req, socket, head) => {
  try {
    const current = new URL(req.url || '/', APP_ORIGIN);
    const configuredPublic = matchesConfiguredPublicPath(current.pathname, PUBLIC_PATHS);
    const session = configuredPublic ? null : await auth.authenticate(req);
    const port = Number(UPSTREAM.port || (UPSTREAM.protocol === 'https:' ? 443 : 80));
    const connect = UPSTREAM.protocol === 'https:' ? tlsConnect : netConnect;
    const upstreamSocket = connect({ host: UPSTREAM.hostname, port, servername: UPSTREAM.hostname }, () => {
      upstreamSocket.write(websocketRequest(req, session));
      if (head.length) upstreamSocket.write(head);
      socket.pipe(upstreamSocket).pipe(socket);
    });
    upstreamSocket.on('error', () => socket.destroy());
  } catch {
    socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
  }
});

const maintenance = setInterval(() => auth.cleanup().catch(() => {}), 60 * 60 * 1000);
maintenance.unref();

server.listen(PORT, HOST, () => {
  console.log(`KAI login gateway listening on ${HOST}:${PORT}`);
});
