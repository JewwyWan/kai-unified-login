import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  approvalCsrfMatches,
  approvalCsrfToken,
  claimMatches,
  clientRepresentation,
  decryptJson,
  domainVerificationMatches,
  domainVerificationPath,
  domainVerificationToken,
  enrollmentActor,
  encryptJson,
  encryptionKey,
  isPublicAddress,
  normalizeEnrollmentRequest,
  normalizeOwnerUsername,
  requirePublicDnsAddresses,
} from './lib.js';

const gateway = {
  mode: 'gateway',
  clientId: 'supplier-web',
  appOrigin: 'https://supplier.kai.com',
  callbackPath: '/auth/callback',
  claimHash: 'a'.repeat(64),
  ownerUsername: 'site-owner',
};

test('accepts exact KAI HTTPS origins and fixed gateway callback', () => {
  assert.deepEqual(normalizeEnrollmentRequest(gateway), gateway);
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, appOrigin: 'http://supplier.kai.com' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, appOrigin: 'https://.kai.com' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, appOrigin: 'https://bad..kai.com' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, appOrigin: 'https://id.kai.com' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, appOrigin: 'https://supplier.kai.com/path' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, callbackPath: '/evil' }));
  assert.throws(() => normalizeEnrollmentRequest({ ...gateway, ownerUsername: '' }), /站长/);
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

test('normalizes an optional station owner username', () => {
  assert.equal(normalizeOwnerUsername(' Kai-Founder '), 'kai-founder');
  assert.equal(normalizeOwnerUsername(''), '');
  assert.throws(() => normalizeOwnerUsername('x'));
  assert.throws(() => normalizeOwnerUsername('owner@example.com'));
});

test('builds request-bound HTTPS domain verification values', () => {
  const key = encryptionKey(Buffer.alloc(32, 9).toString('base64'));
  const request = {
    id: '83f2a6e0-94e6-4cb0-9084-3a2161e8bf93',
    app_origin: 'https://supplier.kai.com',
    claim_hash: 'a'.repeat(64),
  };
  const token = domainVerificationToken(key, request);
  assert.equal(domainVerificationPath(request.id), `/.well-known/kai-enroll/${request.id}`);
  assert.equal(domainVerificationMatches(key, request, token), true);
  assert.equal(domainVerificationMatches(key, { ...request, app_origin: 'https://other.kai.com' }, token), false);
});

test('rejects private, loopback, documentation and mapped private addresses for proof fetches', () => {
  for (const address of [
    '0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254',
    '172.16.0.1', '192.0.2.1', '192.168.1.1', '198.18.0.1', '198.51.100.1',
    '203.0.113.1', '224.0.0.1', '240.0.0.1', '255.255.255.255',
    '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::1',
    '100::1', '2001:db8::1', 'fc00::1', 'fe80::1', 'ff00::1',
  ]) {
    assert.equal(isPublicAddress(address), false, address);
  }
  for (const address of ['1.1.1.1', '8.8.8.8', '::ffff:8.8.8.8', '2606:4700:4700::1111']) {
    assert.equal(isPublicAddress(address), true, address);
  }
});

test('rejects the whole DNS answer set when any address is non-public', () => {
  assert.deepEqual(requirePublicDnsAddresses([
    { address: '1.1.1.1', family: 4 },
    { address: '2606:4700:4700::1111', family: 6 },
    { address: '1.1.1.1', family: 4 },
  ]), [
    { address: '1.1.1.1', family: 4 },
    { address: '2606:4700:4700::1111', family: 6 },
  ]);
  assert.throws(() => requirePublicDnsAddresses([
    { address: '1.1.1.1', family: 4 },
    { address: '127.0.0.1', family: 4 },
  ]), /非公网/);
  assert.throws(() => requirePublicDnsAddresses([]), /没有解析地址/);
});

test('only an explicitly assigned KAI admin is an approval actor', () => {
  const issuer = 'https://id.kai.com/realms/kai';
  const user = enrollmentActor({
    'x-kai-issuer': issuer,
    'x-kai-subject': 'partner-user',
    'x-kai-roles': 'user',
  }, issuer);
  assert.equal(user.authenticated, true);
  assert.equal(user.admin, false);
  assert.equal(user.username, '');

  const admin = enrollmentActor({
    'x-kai-issuer': issuer,
    'x-kai-subject': 'platform-admin',
    'x-kai-username': 'KAI-Founder',
    'x-kai-roles': 'user,admin',
  }, issuer);
  assert.equal(admin.authenticated, true);
  assert.equal(admin.admin, true);
  assert.equal(admin.username, 'kai-founder');

  const forged = enrollmentActor({
    'x-kai-issuer': 'https://attacker.invalid/realms/kai',
    'x-kai-subject': 'platform-admin',
    'x-kai-roles': 'admin',
  }, issuer);
  assert.equal(forged.authenticated, false);
  assert.equal(forged.admin, false);
});

test('approval CSRF tokens are request-bound and authenticated', () => {
  const key = encryptionKey(Buffer.alloc(32, 5).toString('base64'));
  const requestId = '83f2a6e0-94e6-4cb0-9084-3a2161e8bf93';
  const token = approvalCsrfToken(key, requestId);
  assert.equal(approvalCsrfMatches(key, requestId, token), true);
  assert.equal(
    approvalCsrfMatches(key, 'f9b7d36b-4e07-4a86-9645-5282e5a8b8d9', token),
    false,
  );
  assert.equal(approvalCsrfMatches(key, requestId, `${token}x`), false);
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
