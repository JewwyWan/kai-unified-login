import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  claimMatches,
  clientRepresentation,
  decryptJson,
  enrollmentActor,
  encryptJson,
  encryptionKey,
  normalizeEnrollmentRequest,
} from './lib.js';

const gateway = {
  mode: 'gateway',
  clientId: 'supplier-web',
  appOrigin: 'https://supplier.kai.com',
  callbackPath: '/auth/callback',
  claimHash: 'a'.repeat(64),
};

test('accepts exact KAI HTTPS origins and fixed gateway callback', () => {
  assert.deepEqual(normalizeEnrollmentRequest(gateway), gateway);
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, appOrigin: 'http://supplier.kai.com' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, appOrigin: 'https://id.kai.com' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, appOrigin: 'https://supplier.kai.com/path' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, callbackPath: '/evil' }));
});

test('client registration disables unsafe grants and uses exact redirects', () => {
  const value = clientRepresentation(gateway);
  assert.deepEqual(value.redirectUris, ['https://supplier.kai.com/auth/callback']);
  assert.deepEqual(value.webOrigins, ['https://supplier.kai.com']);
  assert.equal(value.implicitFlowEnabled, false);
  assert.equal(value.directAccessGrantsEnabled, false);
  assert.equal(value.serviceAccountsEnabled, false);
  assert.equal(value.attributes['pkce.code.challenge.method'], 'S256');
});

test('claim tokens compare by hash', () => {
  const token = 'local-only-claim-token';
  const hash = createHash('sha256').update(token).digest('hex');
  assert.equal(claimMatches(hash, token), true);
  assert.equal(claimMatches(hash, 'attacker'), false);
});

test('authenticated KAI users can self-approve while admin remains explicit', () => {
  const issuer = 'https://id.kai.com/realms/kai';
  const user = enrollmentActor({
    'x-kai-issuer': issuer,
    'x-kai-subject': 'partner-user',
    'x-kai-roles': 'user',
  }, issuer);
  assert.equal(user.authenticated, true);
  assert.equal(user.admin, false);

  const admin = enrollmentActor({
    'x-kai-issuer': issuer,
    'x-kai-subject': 'platform-admin',
    'x-kai-roles': 'user,admin',
  }, issuer);
  assert.equal(admin.authenticated, true);
  assert.equal(admin.admin, true);

  const forged = enrollmentActor({
    'x-kai-issuer': 'https://attacker.invalid/realms/kai',
    'x-kai-subject': 'platform-admin',
    'x-kai-roles': 'admin',
  }, issuer);
  assert.equal(forged.authenticated, false);
  assert.equal(forged.admin, false);
});

test('enrollment bundles are encrypted and authenticated', () => {
  const key = encryptionKey(Buffer.alloc(32, 7).toString('base64'));
  const bundle = { clientId: 'supplier-web', clientSecret: 'not-for-logs' };
  const encrypted = encryptJson(bundle, key);
  assert.doesNotMatch(encrypted, /not-for-logs/);
  assert.deepEqual(decryptJson(encrypted, key), bundle);
  const pivot = Math.floor(encrypted.length / 2);
  const corrupted = `${encrypted.slice(0, pivot)}${encrypted[pivot] === 'A' ? 'B' : 'A'}${encrypted.slice(pivot + 1)}`;
  assert.throws(() => decryptJson(corrupted, key));
});
