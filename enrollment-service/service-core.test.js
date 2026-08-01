import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  authorizeManagementActor,
  claimProvisioningRequest,
  managementData,
  recordSiteLoginEvent,
} from './service-core.js';

const ownerActor = {
  authenticated: true,
  admin: false,
  issuer: 'https://id.kai.com/realms/kai',
  subject: 'owner-subject',
  username: 'site-owner',
  name: 'Site Owner',
  email: 'owner@example.com',
};

test('management actor binds once and rejects a mismatched or suspended identity', async () => {
  const pool = {
    async query(sql) {
      if (sql.startsWith('SELECT *')) return { rows: [{
        username: 'site-owner',
        issuer: ownerActor.issuer,
        subject: ownerActor.subject,
        status: 'active',
      }] };
      return { rows: [] };
    },
  };
  await assert.doesNotReject(() => authorizeManagementActor(pool, ownerActor));
  await assert.rejects(() => authorizeManagementActor({
    ...pool,
    async query(sql) {
      if (sql.startsWith('SELECT *')) return { rows: [{
        issuer: ownerActor.issuer,
        subject: 'someone-else',
        status: 'active',
      }] };
      return { rows: [] };
    },
  }, ownerActor), error => error.code === 'OWNER_IDENTITY_MISMATCH');
  await assert.rejects(() => authorizeManagementActor({
    ...pool,
    async query(sql) {
      if (sql.startsWith('SELECT *')) return { rows: [{ status: 'suspended' }] };
      return { rows: [] };
    },
  }, ownerActor), error => error.code === 'OWNER_SUSPENDED');
});

test('owner data is filtered and unconfigured statistics stay unknown', async () => {
  const calls = [];
  const pool = {
    async query(_sql, values) {
      calls.push(values);
      return { rows: [{
        client_id: 'native-site',
        app_origin: 'https://native.kai.com',
        mode: 'native',
        owner_username: 'site-owner',
        status: 'active',
        reporting_status: 'unsupported_native',
        unique_users: 0,
        login_count: 0,
      }] };
    },
  };
  const data = await managementData(pool, ownerActor);
  assert.deepEqual(calls, [['site-owner']]);
  assert.equal(data.sites[0].uniqueUsers, null);
  assert.equal(data.sites[0].loginCount, null);
  assert.deepEqual(data.owners, []);
});

test('only one verifier can claim provisioning', async () => {
  let available = true;
  const pool = {
    async query() {
      if (!available) return { rows: [] };
      available = false;
      return { rows: [{ id: 'request', status: 'provisioning' }] };
    },
  };
  const [first, second] = await Promise.all([
    claimProvisioningRequest(pool, 'request'),
    claimProvisioningRequest(pool, 'request'),
  ]);
  assert.equal([first, second].filter(Boolean).length, 1);
});

test('login events require the per-site token and upsert the anonymous user', async () => {
  const token = 'report-token-kept-on-the-site';
  const userKey = 'a'.repeat(43);
  const transaction = [];
  const db = {
    async query(sql, values) {
      transaction.push({ sql, values });
      return { rows: [] };
    },
    release() {},
  };
  const pool = {
    async query() {
      return { rows: [{
        client_id: 'gateway-site',
        report_token_hash: createHash('sha256').update(token).digest('hex'),
        status: 'active',
      }] };
    },
    async connect() { return db; },
  };
  await assert.rejects(
    () => recordSiteLoginEvent(pool, 'gateway-site', 'Bearer wrong', { userKey }),
    error => error.status === 401 && error.code === 'REPORT_TOKEN_INVALID',
  );
  await recordSiteLoginEvent(pool, 'gateway-site', `Bearer ${token}`, { userKey });
  assert.equal(transaction[0].sql, 'BEGIN');
  assert.match(transaction[1].sql, /ON CONFLICT/);
  assert.deepEqual(transaction[1].values, ['gateway-site', userKey]);
  assert.equal(transaction.at(-1).sql, 'COMMIT');
});
