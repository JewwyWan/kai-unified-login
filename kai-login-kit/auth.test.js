import test from 'node:test';
import assert from 'node:assert/strict';
import { AuthService, clientRoles, principalKey, siteRoles } from './auth.js';

const store = {
  putTransaction: async () => {},
  cleanup: async () => {},
};

test('client roles are isolated by client id', () => {
  const claims = {
    resource_access: {
      supplier: { roles: ['user', 'admin', 'user'] },
      wallet: { roles: ['viewer'] },
    },
  };
  assert.deepEqual(clientRoles(claims, 'supplier'), ['user', 'admin']);
  assert.deepEqual(clientRoles(claims, 'wallet'), ['viewer']);
  assert.deepEqual(clientRoles(claims, 'missing'), []);
});

test('every authenticated account receives the ordinary site role', () => {
  assert.deepEqual(siteRoles({}, 'supplier'), ['user']);
  assert.deepEqual(siteRoles({
    resource_access: {
      supplier: { roles: ['admin', 'untrusted-extra-role'] },
    },
  }, 'supplier'), ['user', 'admin']);
});

test('principal identity binds issuer and subject', () => {
  assert.notEqual(
    principalKey({ iss: 'https://id.kai.com/realms/kai', sub: 'one' }),
    principalKey({ iss: 'https://id.kai.com/realms/other', sub: 'one' }),
  );
  assert.notEqual(
    principalKey({ iss: 'https://id.kai.com/realms/kai', sub: 'one' }),
    principalKey({ iss: 'https://id.kai.com/realms/kai', sub: 'two' }),
  );
});

test('production cookie is host-only and secure', () => {
  const auth = new AuthService({
    issuer: 'https://id.kai.com/realms/kai',
    clientId: 'supplier',
    clientSecret: 'test-only',
    appOrigin: 'https://supplier.kai.com',
    store,
  });
  const cookie = auth.cookie('opaque');
  assert.match(cookie, /^__Host-kai_session=/);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Lax/);
  assert.match(cookie, /Secure/);
  assert.doesNotMatch(cookie, /Domain=/i);
});

test('gateway supports a path-scoped OIDC callback without weakening the host-only cookie', () => {
  const auth = new AuthService({
    issuer: 'https://id.kai.com/realms/kai',
    clientId: 'kai-enroll',
    clientSecret: 'test-only',
    appOrigin: 'https://id.kai.com',
    basePath: '/kai-enroll',
    cookieName: '__Host-kai_enroll_session',
    store,
  });
  assert.equal(auth.callbackUrl, 'https://id.kai.com/kai-enroll/auth/callback');
  assert.equal(auth.loggedOutUrl, 'https://id.kai.com/kai-enroll/auth/logged-out');
  assert.match(auth.cookie('opaque'), /^__Host-kai_enroll_session=/);
  assert.throws(() => new AuthService({
    issuer: 'https://id.kai.com/realms/kai',
    clientId: 'kai-enroll',
    clientSecret: 'test-only',
    appOrigin: 'https://id.kai.com',
    basePath: '//evil',
    store,
  }), /AUTH_BASE_PATH/);
});

test('return path cannot escape the application origin', () => {
  const auth = new AuthService({
    issuer: 'https://id.kai.com/realms/kai',
    clientId: 'supplier',
    clientSecret: 'test-only',
    appOrigin: 'https://supplier.kai.com',
    store,
  });
  assert.equal(auth.validateReturnTo('/jobs?id=1'), '/jobs?id=1');
  assert.equal(auth.validateReturnTo('//evil.example'), '/');
  assert.equal(auth.validateReturnTo('https://evil.example'), '/');
  assert.equal(auth.validateReturnTo('/\\evil.example'), '/');
});

test('trusted origin check is exact and mandatory', () => {
  const auth = new AuthService({
    issuer: 'https://id.kai.com/realms/kai',
    clientId: 'supplier',
    clientSecret: 'test-only',
    appOrigin: 'https://supplier.kai.com',
    store,
  });
  assert.doesNotThrow(() => auth.assertTrustedOrigin({ headers: { origin: 'https://supplier.kai.com' } }));
  assert.throws(() => auth.assertTrustedOrigin({ headers: { origin: 'https://evil.example' } }));
  assert.throws(() => auth.assertTrustedOrigin({ headers: {} }));
});

test('gateway defaults to all authenticated KAI accounts', () => {
  const auth = new AuthService({
    issuer: 'https://id.kai.com/realms/kai',
    clientId: 'supplier',
    clientSecret: 'test-only',
    appOrigin: 'https://supplier.kai.com',
    store,
  });
  assert.equal(auth.accessPolicy, 'authenticated');
  assert.throws(() => new AuthService({
    issuer: 'https://id.kai.com/realms/kai',
    clientId: 'supplier',
    clientSecret: 'test-only',
    appOrigin: 'https://supplier.kai.com',
    store,
    accessPolicy: 'anything',
  }), /ACCESS_POLICY/);
});
