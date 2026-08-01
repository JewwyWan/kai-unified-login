import test from 'node:test';
import assert from 'node:assert/strict';
import { validateHeaderValue } from 'node:http';
import {
  identityHeaders,
  isPublicPath,
  matchesConfiguredPublicPath,
  proxyHeaders,
  publicPaths,
} from './gateway-utils.js';

const session = {
  owner: { iss: 'https://id.kai.com/realms/kai', sub: 'subject-1' },
  profile: {
    preferred_username: 'alice',
    name: 'Alice',
    email: 'alice@example.com',
  },
  roles: ['user', 'admin'],
};

test('identity headers contain verified issuer and subject', () => {
  assert.deepEqual(identityHeaders(session), {
    'x-kai-issuer': 'https://id.kai.com/realms/kai',
    'x-kai-subject': 'subject-1',
    'x-kai-username': 'alice',
    'x-kai-name': 'Alice',
    'x-kai-email': 'alice@example.com',
    'x-kai-roles': 'user,admin',
  });
});

test('unicode profile values are reversibly encoded into valid HTTP headers', () => {
  const headers = identityHeaders({
    ...session,
    profile: {
      preferred_username: '张三',
      name: '张三 Founder',
      email: 'alice@example.com',
    },
  });

  assert.equal(decodeURIComponent(headers['x-kai-username']), '张三');
  assert.equal(headers['x-kai-username-encoding'], 'percent-utf8');
  assert.equal(decodeURIComponent(headers['x-kai-name']), '张三 Founder');
  assert.equal(headers['x-kai-name-encoding'], 'percent-utf8');
  assert.equal(headers['x-kai-email'], 'alice@example.com');
  assert.equal(headers['x-kai-email-encoding'], undefined);
  for (const [name, value] of Object.entries(headers)) {
    assert.doesNotThrow(() => validateHeaderValue(name, value));
  }
});

test('identity headers remove control characters before proxying', () => {
  const headers = identityHeaders({
    ...session,
    profile: {
      preferred_username: 'alice\r\nx-admin: true',
      name: 'Alice\u0000Founder',
      email: 'alice@example.com',
    },
  });

  assert.equal(headers['x-kai-username'], 'alicex-admin: true');
  assert.equal(headers['x-kai-name'], 'AliceFounder');
});

test('spoofed public identity headers are removed', () => {
  const req = {
    headers: {
      host: 'supplier.kai.com',
      'x-kai-subject': 'attacker',
      'x-kai-roles': 'admin',
      'x-kai-name-encoding': 'attacker-controlled',
      cookie: '__Host-kai_session=opaque; upstream_theme=dark',
      accept: 'text/html',
    },
    socket: { remoteAddress: '127.0.0.1' },
  };
  const headers = proxyHeaders(req, new URL('http://upstream:3000'), session);
  assert.equal(headers['x-kai-subject'], 'subject-1');
  assert.equal(headers['x-kai-roles'], 'user,admin');
  assert.equal(headers['x-kai-name-encoding'], undefined);
  assert.equal(headers.host, 'supplier.kai.com');
  assert.equal(headers.cookie, 'upstream_theme=dark');
});

test('public path parsing rejects unsafe values', () => {
  assert.deepEqual(
    publicPaths('/assets,/public,/kai-enroll/api/sites/*/login-events,//evil,relative,/bad\\path,/a/*/*'),
    ['/assets', '/public', '/kai-enroll/api/sites/*/login-events'],
  );
  assert.equal(isPublicPath('/healthz'), true);
  assert.equal(isPublicPath('/auth/login'), true);
  assert.equal(isPublicPath('/assets/app.js', ['/assets']), true);
  assert.equal(
    isPublicPath('/kai-enroll/api/sites/demo-web/login-events', ['/kai-enroll/api/sites/*/login-events']),
    true,
  );
  assert.equal(
    isPublicPath('/kai-enroll/api/sites/demo-web/admin', ['/kai-enroll/api/sites/*/login-events']),
    false,
  );
  assert.equal(
    matchesConfiguredPublicPath(
      '/kai-enroll/api/sites/demo-web/login-events',
      ['/kai-enroll/api/sites/*/login-events'],
    ),
    true,
  );
  assert.equal(
    matchesConfiguredPublicPath('/api/me', ['/kai-enroll/api/sites/*/login-events']),
    false,
  );
  assert.equal(isPublicPath('/private', ['/assets']), false);
});
