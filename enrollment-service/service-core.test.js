import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  authorizeManagementActor,
  claimProvisioningRequest,
  managementData,
  recordSiteLoginEvent,
  siteMemberData,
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
  assert.deepEqual(data.activeRequests, []);
  assert.deepEqual(data.pendingRequests, []);
});

test('founder management data exposes automatic progress and legacy pending requests without secrets', async () => {
  const calls = [];
  const pending = {
    id: '8b147ac6-708e-4d37-b934-6e9dfb995150',
    client_id: 'example-web',
    app_origin: 'https://example.kai.com',
    callback_path: '/auth/callback',
    mode: 'gateway',
    status: 'pending',
    owner_username: 'example-owner',
    created_at: '2026-08-05T00:00:00Z',
    expires_at: '2026-08-05T02:00:00Z',
  };
  const active = { ...pending, id: '92f0653e-7356-4265-bd7d-4f7afecb71ee', status: 'verifying' };
  const pool = {
    async query(sql) {
      calls.push(sql);
      if (sql.includes('FROM managed_sites s')) return { rows: [] };
      if (sql.includes('FROM station_owners o')) return { rows: [] };
      if (sql.includes("WHERE status='pending'")) return { rows: [pending] };
      if (sql.includes("WHERE status IN ('verifying'")) return { rows: [active] };
      if (sql.includes('FROM enrollment_requests ORDER BY')) return { rows: [pending] };
      throw new Error(`unexpected query: ${sql}`);
    },
  };
  const data = await managementData(pool, { ...ownerActor, admin: true });
  assert.equal(data.activeRequests[0].status, 'verifying');
  assert.equal(data.pendingRequests.length, 1);
  assert.equal(data.pendingRequests[0].client_id, 'example-web');
  assert.equal(data.recentRequests.length, 1);
  assert.equal(JSON.stringify(data).includes('claim_hash'), false);
  assert.equal(JSON.stringify(data).includes('bundle_ciphertext'), false);
  assert.equal(calls.filter(sql => sql.includes('enrollment_requests')).length, 3);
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

test('site member data is owner-scoped and never exposes the raw anonymous key', async () => {
  const calls = [];
  const rawUserKey = 'b'.repeat(43);
  const pool = {
    async query(sql, values) {
      calls.push({ sql, values });
      if (sql.includes('FROM managed_sites')) return { rows: [{
        client_id: 'gateway-site',
        app_origin: 'https://gateway.kai.com',
        mode: 'gateway',
        owner_username: 'site-owner',
        status: 'active',
        reporting_status: 'active',
      }] };
      return { rows: [{
        user_key: rawUserKey,
        first_seen_at: '2026-08-01T00:00:00Z',
        last_seen_at: '2026-08-02T00:00:00Z',
        login_count: '3',
        total_count: 1,
        total_logins: '3',
        latest_activity_at: '2026-08-02T00:00:00Z',
      }] };
    },
  };
  const data = await siteMemberData(pool, ownerActor, 'gateway-site');
  assert.deepEqual(calls[0].values, ['gateway-site', 'site-owner']);
  assert.match(data.members[0].memberId, /^KAI-[A-F0-9]{12}$/);
  assert.equal(JSON.stringify(data).includes(rawUserKey), false);
  assert.equal(data.members[0].loginCount, 3);
  assert.equal(data.totalMembers, 1);
  assert.equal(data.totalLogins, 3);
});

test('site member data hides sites outside the owner scope', async () => {
  const pool = { async query() { return { rows: [] }; } };
  await assert.rejects(
    () => siteMemberData(pool, ownerActor, 'other-site'),
    error => error.status === 404 && error.code === 'SITE_NOT_FOUND',
  );
});

test('founder site member data is not restricted to one owner', async () => {
  const calls = [];
  const pool = {
    async query(sql, values) {
      calls.push(values);
      if (sql.includes('FROM managed_sites')) return { rows: [{
        client_id: 'another-site',
        app_origin: 'https://another.kai.com',
        mode: 'gateway',
        owner_username: 'another-owner',
        status: 'active',
        reporting_status: 'active',
      }] };
      return { rows: [] };
    },
  };
  await siteMemberData(pool, { ...ownerActor, admin: true }, 'another-site');
  assert.deepEqual(calls[0], ['another-site', null]);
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
