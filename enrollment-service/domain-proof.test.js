import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import { domainVerificationToken, encryptionKey } from './lib.js';
import {
  fetchProofFromAddress,
  proofRequestOptions,
  verifyDomainControl,
} from './domain-proof.js';

const row = {
  id: '83f2a6e0-94e6-4cb0-9084-3a2161e8bf93',
  app_origin: 'https://proof-test.kai.com',
  claim_hash: 'a'.repeat(64),
};
const key = encryptionKey(Buffer.alloc(32, 11).toString('base64'));

test('proof requests pin the resolved IP while validating the original hostname', () => {
  const options = proofRequestOptions(
    'proof-test.kai.com',
    '/.well-known/kai-enroll/request',
    '1.1.1.1',
    4,
    9000,
  );
  assert.equal(options.hostname, '1.1.1.1');
  assert.equal(options.servername, 'proof-test.kai.com');
  assert.equal(options.headers.Host, 'proof-test.kai.com');
  assert.equal(options.path, '/.well-known/kai-enroll/request');
  assert.equal(options.timeout, 9000);
  assert.equal(typeof options.checkServerIdentity, 'function');
});

test('private or mixed DNS results fail before any HTTPS request', async () => {
  let fetches = 0;
  await assert.rejects(() => verifyDomainControl(row, key, {
    lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
    fetchProof: async () => { fetches += 1; },
  }), /非公网/);
  await assert.rejects(() => verifyDomainControl(row, key, {
    lookupFn: async () => [
      { address: '1.1.1.1', family: 4 },
      { address: '10.0.0.1', family: 4 },
    ],
    fetchProof: async () => { fetches += 1; },
  }), /非公网/);
  assert.equal(fetches, 0);
});

test('valid request-bound proof succeeds and mismatched proof fails', async () => {
  const expected = domainVerificationToken(key, row);
  const lookupFn = async () => [{ address: '1.1.1.1', family: 4 }];
  await assert.doesNotReject(() => verifyDomainControl(row, key, {
    lookupFn,
    fetchProof: async () => expected,
  }));
  await assert.rejects(() => verifyDomainControl(row, key, {
    lookupFn,
    fetchProof: async () => 'wrong-request-proof',
  }), /内容不匹配/);
});

function fakeRequest(statusCode, body) {
  return (_options, callback) => {
    const outgoing = new EventEmitter();
    outgoing.end = () => {
      const response = new EventEmitter();
      response.statusCode = statusCode;
      callback(response);
      queueMicrotask(() => {
        if (body) response.emit('data', Buffer.from(body));
        response.emit('end');
      });
    };
    outgoing.destroy = error => queueMicrotask(() => outgoing.emit('error', error));
    return outgoing;
  };
}

test('proof fetch rejects redirects and oversized responses', async () => {
  await assert.rejects(() => fetchProofFromAddress(
    'proof-test.kai.com', '/proof', '1.1.1.1', 4,
    { request: fakeRequest(302, 'moved') },
  ), /HTTP 302/);
  await assert.rejects(() => fetchProofFromAddress(
    'proof-test.kai.com', '/proof', '1.1.1.1', 4,
    { request: fakeRequest(200, 'x'.repeat(513)) },
  ), /响应过大/);
});
