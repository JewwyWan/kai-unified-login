const IDENTITY_HEADERS = [
  'x-kai-issuer',
  'x-kai-subject',
  'x-kai-username',
  'x-kai-name',
  'x-kai-email',
  'x-kai-roles',
];

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

function safeHeader(value) {
  return String(value ?? '').replace(/[\r\n]/g, '').slice(0, 4096);
}

function withoutGatewayCookie(value) {
  return String(value || '')
    .split(';')
    .map(item => item.trim())
    .filter(item => item && !/^(__Host-kai_session|kai_session)=/i.test(item))
    .join('; ');
}

export function identityHeaders(session) {
  return {
    'x-kai-issuer': safeHeader(session.owner.iss),
    'x-kai-subject': safeHeader(session.owner.sub),
    'x-kai-username': safeHeader(session.profile.preferred_username),
    'x-kai-name': safeHeader(session.profile.name),
    'x-kai-email': safeHeader(session.profile.email),
    'x-kai-roles': safeHeader((session.roles || []).join(',')),
  };
}

export function proxyHeaders(req, upstream, session, { websocket = false } = {}) {
  const headers = {};
  for (const [name, value] of Object.entries(req.headers)) {
    const lower = name.toLowerCase();
    if (IDENTITY_HEADERS.includes(lower)) continue;
    if (!websocket && HOP_BY_HOP_HEADERS.has(lower)) continue;
    if (lower === 'cookie') {
      const cookie = withoutGatewayCookie(value);
      if (cookie) headers.cookie = cookie;
      continue;
    }
    if (value !== undefined) headers[lower] = value;
  }
  headers.host = upstream.host;
  headers['x-forwarded-host'] = safeHeader(req.headers.host);
  headers['x-forwarded-proto'] = 'https';
  headers['x-forwarded-for'] = safeHeader(
    [req.socket.remoteAddress, req.headers['x-forwarded-for']].filter(Boolean).join(', '),
  );
  if (session) Object.assign(headers, identityHeaders(session));
  return headers;
}

export function wantsHtml(req) {
  return req.method === 'GET' && String(req.headers.accept || '').includes('text/html');
}

export function isPublicPath(pathname, configured = []) {
  return pathname === '/healthz'
    || pathname.startsWith('/auth/')
    || pathname === '/api/me'
    || configured.some(prefix => pathname === prefix || pathname.startsWith(`${prefix}/`));
}

export function publicPaths(value) {
  return String(value || '')
    .split(',')
    .map(item => item.trim())
    .filter(item => item.startsWith('/') && !item.startsWith('//') && !item.includes('\\'));
}
