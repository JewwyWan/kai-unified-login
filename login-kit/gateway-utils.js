const IDENTITY_HEADERS = [
  'x-kai-issuer',
  'x-kai-subject',
  'x-kai-username',
  'x-kai-username-encoding',
  'x-kai-name',
  'x-kai-name-encoding',
  'x-kai-email',
  'x-kai-email-encoding',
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

const MAX_HEADER_LENGTH = 4096;

function truncatePercentEncoded(value) {
  let result = value.slice(0, MAX_HEADER_LENGTH);
  while (/%(?:[0-9A-F]?)$/i.test(result)) result = result.slice(0, -1);
  return result;
}

function cleanHeader(value) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '')
    .trim();
}

function safeHeader(value) {
  const clean = cleanHeader(value);
  if (/^[\x20-\x7e]*$/.test(clean)) return clean.slice(0, MAX_HEADER_LENGTH);
  return truncatePercentEncoded(encodeURIComponent(clean.toWellFormed()));
}

function profileHeader(value) {
  const clean = cleanHeader(value);
  return {
    value: safeHeader(clean),
    encoding: /^[\x20-\x7e]*$/.test(clean) ? null : 'percent-utf8',
  };
}

function withoutGatewayCookie(value) {
  return String(value || '')
    .split(';')
    .map(item => item.trim())
    .filter(item => item && !/^(__Host-kai_session|kai_session)=/i.test(item))
    .join('; ');
}

export function identityHeaders(session) {
  const username = profileHeader(session.profile.preferred_username);
  const name = profileHeader(session.profile.name);
  const email = profileHeader(session.profile.email);
  const headers = {
    'x-kai-issuer': safeHeader(session.owner.iss),
    'x-kai-subject': safeHeader(session.owner.sub),
    'x-kai-username': username.value,
    'x-kai-name': name.value,
    'x-kai-email': email.value,
    'x-kai-roles': safeHeader((session.roles || []).join(',')),
  };
  if (username.encoding) headers['x-kai-username-encoding'] = username.encoding;
  if (name.encoding) headers['x-kai-name-encoding'] = name.encoding;
  if (email.encoding) headers['x-kai-email-encoding'] = email.encoding;
  return headers;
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
  headers.host = safeHeader(req.headers.host) || upstream.host;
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

export function matchesConfiguredPublicPath(pathname, configured = []) {
  return configured.some(prefix => {
    if (!prefix.includes('*')) return pathname === prefix || pathname.startsWith(`${prefix}/`);
    const expected = prefix.split('/');
    const actual = pathname.split('/');
    return expected.length === actual.length
      && expected.every((segment, index) => segment === '*' ? Boolean(actual[index]) : segment === actual[index]);
  });
}

export function isPublicPath(pathname, configured = []) {
  return pathname === '/healthz'
    || pathname.startsWith('/auth/')
    || pathname === '/api/me'
    || matchesConfiguredPublicPath(pathname, configured);
}

export function publicPaths(value) {
  return String(value || '')
    .split(',')
    .map(item => item.trim())
    .filter(item => item.startsWith('/')
      && !item.startsWith('//')
      && !item.includes('\\')
      && item.split('/').filter(segment => segment === '*').length <= 1);
}
