import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import pg from 'pg';
import { verifyDomainControl } from './domain-proof.js';
import {
  authorizeManagementActor,
  claimProvisioningRequest,
  managementData,
  recordSiteLoginEvent,
} from './service-core.js';
import {
  approvalCsrfMatches,
  approvalCsrfToken,
  claimMatches,
  clientRepresentation,
  decryptJson,
  domainVerificationPath,
  domainVerificationToken,
  enrollmentActor,
  encryptJson,
  encryptionKey,
  html,
  normalizeEnrollmentRequest,
  normalizeOwnerUsername,
} from './lib.js';

const { Pool } = pg;
const PORT = Number.parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const ISSUER = String(process.env.OIDC_ISSUER || 'https://id.kai.com/realms/kai').replace(/\/$/, '');
const PUBLIC_ORIGIN = new URL(process.env.PUBLIC_ORIGIN || 'https://id.kai.com/kai-enroll');
const BASE_PATH = PUBLIC_ORIGIN.pathname.replace(/\/$/, '');
const INITIAL_ACCESS_TOKEN = String(process.env.KEYCLOAK_INITIAL_ACCESS_TOKEN || '');
const MASTER_KEY = encryptionKey(process.env.ENROLLMENT_MASTER_KEY);
const DOWNLOAD_FILE = process.env.KAI_LOGIN_KIT_DOWNLOAD || '';
const DOWNLOAD_NAME = process.env.KAI_LOGIN_KIT_NAME || 'kai-login-kit-v1.3.6.tar.gz';
const REQUEST_TTL_MS = Number.parseInt(process.env.REQUEST_TTL_MS || '7200000', 10);
const MAX_BODY_BYTES = 24 * 1024;
const PROOF_TIMEOUT_MS = Number.parseInt(process.env.PROOF_TIMEOUT_MS || '10000', 10);
const REPORT_TOKEN_BYTES = 32;

if (
  PUBLIC_ORIGIN.protocol !== 'https:'
  || PUBLIC_ORIGIN.origin !== 'https://id.kai.com'
  || BASE_PATH !== '/kai-enroll'
) {
  throw new Error('PUBLIC_ORIGIN 必须是 https://id.kai.com/kai-enroll');
}
if (!INITIAL_ACCESS_TOKEN) throw new Error('缺少 KEYCLOAK_INITIAL_ACCESS_TOKEN');

const pool = new Pool({
  host: process.env.DB_HOST || 'db',
  port: Number.parseInt(process.env.DB_PORT || '5432', 10),
  database: process.env.DB_NAME || 'kai_enroll',
  user: process.env.DB_USER || 'kai_enroll',
  password: process.env.DB_PASSWORD,
  max: 10,
  idleTimeoutMillis: 30_000,
});

await pool.query(`
  CREATE TABLE IF NOT EXISTS enrollment_requests (
    id uuid PRIMARY KEY,
    mode text NOT NULL,
    client_id text NOT NULL,
    app_origin text NOT NULL,
    callback_path text NOT NULL,
    claim_hash text NOT NULL,
    status text NOT NULL,
    bundle_ciphertext text,
    registration_ciphertext text,
    approved_by text,
    error_message text,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    approved_at timestamptz,
    consumed_at timestamptz
  )
`);
await pool.query(`
  CREATE INDEX IF NOT EXISTS enrollment_requests_status_expires_idx
  ON enrollment_requests(status, expires_at)
`);
await pool.query(`
  ALTER TABLE enrollment_requests
    ADD COLUMN IF NOT EXISTS owner_username text,
    ADD COLUMN IF NOT EXISTS verified_at timestamptz,
    ADD COLUMN IF NOT EXISTS management_imported_at timestamptz;

  CREATE TABLE IF NOT EXISTS station_owners (
    username text PRIMARY KEY,
    issuer text,
    subject text,
    display_name text,
    email text,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
  );

  CREATE TABLE IF NOT EXISTS managed_sites (
    client_id text PRIMARY KEY,
    app_origin text NOT NULL UNIQUE,
    mode text NOT NULL CHECK (mode IN ('gateway','native')),
    callback_path text NOT NULL,
    owner_username text,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    report_token_hash text,
    reporting_status text NOT NULL DEFAULT 'not_configured',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
  );

  CREATE TABLE IF NOT EXISTS site_login_users (
    client_id text NOT NULL REFERENCES managed_sites(client_id) ON DELETE CASCADE,
    user_key text NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    login_count bigint NOT NULL DEFAULT 1,
    PRIMARY KEY (client_id, user_key)
  );
  CREATE INDEX IF NOT EXISTS site_login_users_last_seen_idx
    ON site_login_users(client_id, last_seen_at DESC);

  WITH imported AS (
    INSERT INTO managed_sites
      (client_id,app_origin,mode,callback_path,owner_username,status,reporting_status,created_at,updated_at)
    SELECT DISTINCT ON (app_origin)
      client_id,app_origin,mode,callback_path,NULL,'active','not_configured',created_at,COALESCE(consumed_at,created_at)
    FROM enrollment_requests
    WHERE status='consumed' AND management_imported_at IS NULL
    ORDER BY app_origin, consumed_at DESC NULLS LAST
    ON CONFLICT DO NOTHING
    RETURNING client_id
  )
  UPDATE enrollment_requests
  SET management_imported_at=now()
  WHERE status='consumed' AND management_imported_at IS NULL;
`);

function path(value) {
  return `${BASE_PATH}${value}`;
}

function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, status, body, headers = {}) {
  securityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
  res.end(JSON.stringify(body));
}

function sendHtml(res, status, title, content) {
  securityHeaders(res);
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  );
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${html(title)} · KAI 接入中心</title>
<style>
body{margin:0;background:#f5f3ec;color:#17211d;font:15px/1.65 system-ui,-apple-system,"Segoe UI","Noto Sans SC",sans-serif}
main{width:min(1120px,calc(100% - 28px));margin:5vh auto;padding:28px;background:#fff;border:1px solid #d9ddd9;border-radius:18px;box-shadow:0 20px 60px #24312b16}
h1{margin:0 0 8px;font-size:32px;letter-spacing:-.04em}p{color:#65716b}dl{display:grid;grid-template-columns:140px 1fr;gap:8px;margin:24px 0}dt{color:#65716b}dd{margin:0;font-weight:650;word-break:break-word}
a,button{display:inline-flex;min-height:42px;align-items:center;padding:0 15px;border-radius:10px;font:inherit;font-weight:750;text-decoration:none;cursor:pointer}
a{color:#075a43;background:#e6f5ed}button{color:#fff;background:#0b6b4f;border:0}.danger{background:#a33b2b}.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:22px}
.status{padding:12px 14px;border-radius:10px;background:#edf8f2;color:#075a43}.error{background:#fff0eb;color:#8b321f}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.top{display:flex;justify-content:space-between;gap:18px;align-items:flex-start}.eyebrow{margin:0;color:#087152;font-weight:750}.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:24px 0}.metric{padding:16px;border:1px solid #dfe5e1;border-radius:14px;background:#f8faf8}.metric span{display:block;color:#65716b}.metric strong{display:block;margin-top:5px;font-size:26px}.section{margin-top:30px}.table-wrap{overflow:auto;border:1px solid #dfe5e1;border-radius:14px}table{width:100%;border-collapse:collapse;min-width:760px}th,td{padding:12px 14px;text-align:left;border-bottom:1px solid #e8ece9;vertical-align:top}th{color:#56635d;background:#f7f9f7;font-size:13px}tr:last-child td{border-bottom:0}.badge{display:inline-flex;padding:3px 8px;border-radius:999px;background:#edf8f2;color:#075a43;font-size:12px;font-weight:750}.badge.muted{background:#f1f2f1;color:#626b67}.badge.warn{background:#fff0eb;color:#8b321f}form.inline{display:flex;gap:6px;align-items:center}input,select{min-height:38px;border:1px solid #cfd7d2;border-radius:8px;padding:0 9px;font:inherit;max-width:180px}.muted{color:#748079}.empty{padding:24px;text-align:center;color:#748079}.nav-actions{display:flex;gap:8px;flex-wrap:wrap}
@media(max-width:760px){main{margin:2vh auto;padding:18px}.top{display:block}.nav-actions{margin-top:12px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}dl{grid-template-columns:1fr;gap:2px}dd{margin-bottom:10px}}
</style><main>${content}</main></html>`);
}

function redirect(res, location) {
  securityHeaders(res);
  res.writeHead(303, { Location: location });
  res.end();
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw Object.assign(new Error('请求内容过大'), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw Object.assign(new Error('JSON 格式无效'), { status: 400 });
  }
}

async function readForm(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw Object.assign(new Error('请求内容过大'), { status: 413 });
    chunks.push(chunk);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

function sourceIp(req) {
  return String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')
    .split(',')[0]
    .trim()
    .slice(0, 100);
}

const rate = new Map();
function rateAllowed(req) {
  const key = sourceIp(req);
  const now = Date.now();
  const current = rate.get(key);
  if (!current || current.resetAt <= now) {
    rate.set(key, { count: 1, resetAt: now + 60 * 60 * 1000 });
    return true;
  }
  current.count += 1;
  return current.count <= 12;
}

function actor(req) {
  return enrollmentActor(req.headers, ISSUER);
}

async function registerClient(request) {
  const normalized = {
    mode: request.mode,
    clientId: request.client_id,
    appOrigin: request.app_origin,
    callbackPath: request.callback_path,
  };
  const response = await fetch(`${ISSUER}/clients-registrations/default`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${INITIAL_ACCESS_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(clientRepresentation(normalized)),
    signal: AbortSignal.timeout(20_000),
  });
  const body = await response.text();
  if (!response.ok) throw new Error(`Keycloak Client 创建失败（HTTP ${response.status}）`);
  let value;
  try {
    value = JSON.parse(body);
  } catch {
    throw new Error('Keycloak Client 创建响应无效');
  }
  if (!value.secret || !value.registrationAccessToken) {
    throw new Error('Keycloak 未返回一次性 Client 凭据');
  }
  return value;
}

async function deleteRegisteredClient(clientId, registrationAccessToken) {
  if (!registrationAccessToken) return;
  await fetch(`${ISSUER}/clients-registrations/default/${encodeURIComponent(clientId)}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${registrationAccessToken}` },
    signal: AbortSignal.timeout(10_000),
  }).catch(() => {});
}

async function provisionRequest(row, approvedBy) {
  const existing = await pool.query(
    `SELECT client_id,app_origin FROM managed_sites
     WHERE client_id=$1 OR app_origin=$2
     LIMIT 1`,
    [row.client_id, row.app_origin],
  );
  if (existing.rowCount) {
    const error = new Error('该 Client ID 或站点域名已经接入，请使用现有配置修复');
    error.code = 'SITE_ALREADY_ENROLLED';
    error.status = 409;
    throw error;
  }

  let registration;
  const managementToken = row.mode === 'gateway'
    ? randomBytes(REPORT_TOKEN_BYTES).toString('base64url')
    : '';
  try {
    registration = await registerClient(row);
    const managementReportUrl = managementToken
      ? `${PUBLIC_ORIGIN.origin}${path(`/api/sites/${encodeURIComponent(row.client_id)}/login-events`)}`
      : '';
    const bundle = {
      version: 2,
      mode: row.mode,
      issuer: ISSUER,
      clientId: row.client_id,
      clientSecret: registration.secret,
      appOrigin: row.app_origin,
      callbackPath: row.callback_path,
      managementReportUrl,
      managementToken,
    };
    const db = await pool.connect();
    try {
      await db.query('BEGIN');
      if (row.owner_username) {
        await db.query(
          `INSERT INTO station_owners (username)
           VALUES ($1)
           ON CONFLICT (username) DO NOTHING`,
          [row.owner_username],
        );
      }
      await db.query(
        `INSERT INTO managed_sites
          (client_id,app_origin,mode,callback_path,owner_username,status,
           report_token_hash,reporting_status,created_at,updated_at)
         VALUES ($1,$2,$3,$4,$5,'active',$6,$7,now(),now())`,
        [
          row.client_id,
          row.app_origin,
          row.mode,
          row.callback_path,
          row.owner_username || null,
          managementToken ? createHash('sha256').update(managementToken).digest('hex') : null,
          managementToken ? 'awaiting_first_event' : 'unsupported_native',
        ],
      );
      await db.query(
        `UPDATE enrollment_requests
         SET status='approved',bundle_ciphertext=$2,registration_ciphertext=$3,
             approved_by=$4,approved_at=now(),verified_at=COALESCE(verified_at,now()),error_message=NULL
         WHERE id=$1`,
        [
          row.id,
          encryptJson(bundle, MASTER_KEY),
          encryptJson({ token: registration.registrationAccessToken }, MASTER_KEY),
          approvedBy,
        ],
      );
      await db.query('COMMIT');
    } catch (error) {
      await db.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      db.release();
    }
    return bundle;
  } catch (error) {
    await deleteRegisteredClient(row.client_id, registration?.registrationAccessToken);
    throw error;
  }
}

function requestDetails(row) {
  return `<h1>审批站点接入</h1>
<p>请核对域名和接入方式。审批后 Client Secret 只允许最初发起请求的目标服务器领取一次。</p>
<p class="status">仅 KAI 管理员可批准。确认申请人与团队确实控制下方域名和目标服务器后再操作；审批不会授予该站点的用户 admin 权限。</p>
<dl>
  <dt>Client ID</dt><dd><code>${html(row.client_id)}</code></dd>
  <dt>站点地址</dt><dd>${html(row.app_origin)}</dd>
  <dt>接入方式</dt><dd>${row.mode === 'gateway' ? '手搓站登录网关' : '原生 OIDC / New API'}</dd>
  <dt>回调路径</dt><dd><code>${html(row.callback_path)}</code></dd>
  <dt>状态</dt><dd>${html(row.status)}</dd>
  <dt>过期时间</dt><dd>${html(new Date(row.expires_at).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' }))}</dd>
</dl>`;
}

async function loadRequest(id) {
  if (!/^[a-f0-9-]{36}$/.test(id)) return null;
  const result = await pool.query('SELECT * FROM enrollment_requests WHERE id=$1', [id]);
  return result.rows[0] || null;
}

async function requestStatus(req, res, id) {
  const row = await loadRequest(id);
  const corsHeaders = req.headers.origin === 'https://log.kai.com'
    ? { 'Access-Control-Allow-Origin': 'https://log.kai.com', Vary: 'Origin' }
    : {};
  if (!row) {
    sendJson(
      res,
      404,
      { error: { code: 'REQUEST_NOT_FOUND', message: '接入申请不存在或链接不完整' } },
      corsHeaders,
    );
    return;
  }
  const expired = new Date(row.expires_at).getTime() <= Date.now();
  const status = expired && ['pending', 'verifying', 'provisioning', 'approved'].includes(row.status)
    ? 'expired'
    : row.status;
  sendJson(
    res,
    200,
    {
      requestId: row.id,
      clientId: row.client_id,
      appOrigin: row.app_origin,
      mode: row.mode,
      status,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      approvedAt: row.approved_at,
      verifiedAt: row.verified_at,
      consumedAt: row.consumed_at,
      error: row.error_message || null,
    },
    corsHeaders,
  );
}

async function createRequest(req, res) {
  if (!rateAllowed(req)) {
    sendJson(res, 429, { error: { code: 'RATE_LIMITED', message: '请求过于频繁，请稍后再试' } });
    return;
  }
  let value;
  try {
    value = normalizeEnrollmentRequest(await readJson(req));
  } catch (error) {
    throw Object.assign(error, { status: 400 });
  }
  const occupied = await pool.query(
    'SELECT client_id,app_origin FROM managed_sites WHERE client_id=$1 OR app_origin=$2 LIMIT 1',
    [value.clientId, value.appOrigin],
  );
  if (occupied.rowCount) {
    sendJson(res, 409, {
      error: {
        code: 'SITE_ALREADY_ENROLLED',
        message: '该 Client ID 或站点域名已经接入，请让 Agent 使用现有配置检查或修复',
      },
    });
    return;
  }
  const id = randomUUID();
  const expiresAt = new Date(Date.now() + REQUEST_TTL_MS);
  await pool.query(
    `INSERT INTO enrollment_requests
      (id,mode,client_id,app_origin,callback_path,claim_hash,owner_username,status,expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,'verifying',$8)`,
    [
      id,
      value.mode,
      value.clientId,
      value.appOrigin,
      value.callbackPath,
      value.claimHash,
      value.ownerUsername || null,
      expiresAt,
    ],
  );
  const proofRow = {
    id,
    app_origin: value.appOrigin,
    claim_hash: value.claimHash,
  };
  sendJson(res, 201, {
    requestId: id,
    status: 'verifying',
    verification: {
      path: domainVerificationPath(id),
      token: domainVerificationToken(MASTER_KEY, proofRow),
    },
    expiresAt: expiresAt.toISOString(),
  });
}

async function verifyRequest(req, res, id) {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (token.length < 32) {
    sendJson(res, 401, { error: { code: 'CLAIM_REQUIRED', message: '缺少本机验证凭据' } });
    return;
  }
  const row = await loadRequest(id);
  if (!row || !claimMatches(row.claim_hash, token)) {
    sendJson(res, 404, { error: { code: 'REQUEST_NOT_FOUND', message: '接入请求不存在' } });
    return;
  }
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    await pool.query(
      "UPDATE enrollment_requests SET status='expired',bundle_ciphertext=NULL WHERE id=$1",
      [id],
    );
    sendJson(res, 410, { error: { code: 'REQUEST_EXPIRED', message: '接入请求已过期' } });
    return;
  }
  if (row.status === 'approved' || row.status === 'consumed') {
    sendJson(res, 200, { status: row.status });
    return;
  }
  if (row.status === 'provisioning') {
    sendJson(res, 202, { status: row.status });
    return;
  }
  if (row.status !== 'verifying') {
    sendJson(res, 409, { error: { code: 'REQUEST_UNAVAILABLE', message: `接入请求状态：${row.status}` } });
    return;
  }

  try {
    await verifyDomainControl(row, MASTER_KEY, { timeout: PROOF_TIMEOUT_MS });
  } catch (error) {
    const message = String(error?.message || '域名控制验证失败').slice(0, 300);
    await pool.query(
      "UPDATE enrollment_requests SET error_message=$2 WHERE id=$1 AND status='verifying'",
      [id, message],
    );
    sendJson(res, 409, { error: { code: 'DOMAIN_PROOF_FAILED', message } });
    return;
  }

  const claimed = await claimProvisioningRequest(pool, id);
  if (!claimed) {
    sendJson(res, 202, { status: 'provisioning' });
    return;
  }
  try {
    await provisionRequest(claimed, 'automatic-domain-proof');
    sendJson(res, 200, { status: 'approved' });
  } catch (error) {
    const message = String(error?.message || 'provisioning failed').slice(0, 300);
    await pool.query(
      "UPDATE enrollment_requests SET status='failed',bundle_ciphertext=NULL,error_message=$2 WHERE id=$1",
      [id, message],
    );
    sendJson(res, error?.status || 502, {
      error: { code: error?.code || 'PROVISIONING_FAILED', message: '域名已验证，但中央 Client 创建失败' },
    });
  }
}

async function consumeRequest(req, res, id) {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (token.length < 32) {
    sendJson(res, 401, { error: { code: 'CLAIM_REQUIRED', message: '缺少本机领取凭据' } });
    return;
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await client.query(
      'SELECT * FROM enrollment_requests WHERE id=$1 FOR UPDATE',
      [id],
    );
    const row = result.rows[0];
    if (!row || !claimMatches(row.claim_hash, token)) {
      await client.query('ROLLBACK');
      sendJson(res, 404, { error: { code: 'REQUEST_NOT_FOUND', message: '接入请求不存在' } });
      return;
    }
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      await client.query(
        "UPDATE enrollment_requests SET status='expired',bundle_ciphertext=NULL WHERE id=$1",
        [id],
      );
      await client.query('COMMIT');
      sendJson(res, 410, { error: { code: 'REQUEST_EXPIRED', message: '接入请求已过期' } });
      return;
    }
    if (row.status === 'pending' || row.status === 'verifying' || row.status === 'provisioning') {
      await client.query('ROLLBACK');
      sendJson(res, 202, { status: row.status });
      return;
    }
    if (row.status !== 'approved' || !row.bundle_ciphertext) {
      await client.query('ROLLBACK');
      sendJson(res, 410, { error: { code: 'REQUEST_UNAVAILABLE', message: `接入请求状态：${row.status}` } });
      return;
    }
    const bundle = decryptJson(row.bundle_ciphertext, MASTER_KEY);
    await client.query(
      "UPDATE enrollment_requests SET status='consumed',consumed_at=now(),management_imported_at=now(),bundle_ciphertext=NULL WHERE id=$1",
      [id],
    );
    await client.query('COMMIT');
    sendJson(res, 200, bundle);
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function approvalPage(req, res, id) {
  if (!actor(req).admin) {
    sendHtml(
      res,
      403,
      '等待管理员审批',
      `<h1>等待 KAI 管理员审批</h1>
       <p>该链接只供 KAI 管理员处理。接入申请人无需、也不能自行批准。</p>
       <p class="status">请通知 KAI 管理员前往统一审批中心；目标服务器在批准后才能领取配置。</p>`,
    );
    return;
  }
  const row = await loadRequest(id);
  if (!row) {
    sendHtml(res, 404, '请求不存在', '<h1>请求不存在</h1><p>请检查审批链接是否完整。</p>');
    return;
  }
  const expired = new Date(row.expires_at).getTime() <= Date.now();
  const actions = row.status === 'pending' && !expired
    ? `<form method="post" action="${path(`/approve/${id}`)}">
        <input type="hidden" name="csrf" value="${approvalCsrfToken(MASTER_KEY, id)}">
        <div class="actions">
          <button name="action" value="approve">确认并创建 Client</button>
          <button class="danger" name="action" value="reject">拒绝</button>
        </div>
      </form>`
    : `<p class="status${row.status === 'failed' ? ' error' : ''}">当前状态：${html(expired && row.status === 'pending' ? 'expired' : row.status)}</p>`;
  sendHtml(res, 200, '审批站点接入', `${requestDetails(row)}${actions}`);
}

async function approveRequest(req, res, id) {
  const approvalActor = actor(req);
  if (!approvalActor.admin) {
    sendHtml(
      res,
      403,
      '无审批权限',
      '<h1>无审批权限</h1><p>只有 KAI 管理员可以审批站点接入。</p>',
    );
    return;
  }
  const body = await readForm(req);
  if (!approvalCsrfMatches(MASTER_KEY, id, body.get('csrf'))) {
    sendHtml(
      res,
      403,
      '审批页面已失效',
      '<h1>审批页面已失效</h1><p>请返回统一审批中心，重新打开该申请后再操作。</p>',
    );
    return;
  }
  const action = body.get('action');
  if (action === 'reject') {
    await pool.query(
      "UPDATE enrollment_requests SET status='rejected',bundle_ciphertext=NULL WHERE id=$1 AND status='pending'",
      [id],
    );
    sendHtml(res, 200, '已拒绝', '<h1>已拒绝</h1><p>目标服务器无法领取任何 Client 凭据。</p>');
    return;
  }
  if (action !== 'approve') {
    sendJson(res, 400, { error: { code: 'INVALID_ACTION', message: '审批动作无效' } });
    return;
  }
  const claimed = await pool.query(
    `UPDATE enrollment_requests
     SET status='provisioning'
     WHERE id=$1 AND status='pending' AND expires_at>now()
     RETURNING *`,
    [id],
  );
  const row = claimed.rows[0];
  if (!row) {
    sendHtml(res, 409, '无法审批', '<h1>无法审批</h1><p>请求可能已处理或已经过期。</p>');
    return;
  }

  try {
    await provisionRequest(row, `${approvalActor.issuer}|${approvalActor.subject}`);
    sendHtml(
      res,
      200,
      '审批完成',
      `<h1>审批完成</h1><p class="status">Client 已创建。目标服务器现在可以领取一次性配置。</p>
       <dl><dt>Client ID</dt><dd><code>${html(row.client_id)}</code></dd><dt>站点</dt><dd>${html(row.app_origin)}</dd></dl>
       <p>此页面不会显示 Client Secret。</p>`,
    );
  } catch (error) {
    await pool.query(
      "UPDATE enrollment_requests SET status='failed',error_message=$2 WHERE id=$1",
      [id, String(error?.message || 'provisioning failed').slice(0, 300)],
    );
    sendHtml(
      res,
      502,
      '创建失败',
      `<h1>创建失败</h1><p class="status error">${html(error?.message || '中央 Client 创建失败')}</p>
       <p>未向目标服务器发放任何 Secret。</p>`,
    );
  }
}

function managementCsrf(currentActor, scope) {
  return approvalCsrfToken(
    MASTER_KEY,
    `manage:${currentActor.issuer}:${currentActor.subject}:${scope}`,
  );
}

function managementCsrfValid(currentActor, scope, value) {
  return approvalCsrfMatches(
    MASTER_KEY,
    `manage:${currentActor.issuer}:${currentActor.subject}:${scope}`,
    value,
  );
}

function displayTime(value) {
  return value
    ? new Date(value).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' })
    : '—';
}

async function managementApi(req, res) {
  const currentActor = await authorizeManagementActor(pool, actor(req));
  const data = await managementData(pool, currentActor);
  sendJson(res, 200, {
    viewer: {
      username: currentActor.username,
      name: currentActor.name,
      role: currentActor.admin ? 'founder' : 'owner',
    },
    ...data,
  });
}

async function managementPage(req, res) {
  let currentActor;
  try {
    currentActor = await authorizeManagementActor(pool, actor(req));
  } catch (error) {
    sendHtml(
      res,
      error?.status || 403,
      '暂无管理权限',
      `<h1>暂无管理权限</h1><p>${html(error.message)}</p><p class="status">完成站点自动接入并填写你的 KAI 用户名后，此处会自动出现名下站点。</p>`,
    );
    return;
  }
  const data = await managementData(pool, currentActor);
  const metrics = {
    sites: data.sites.length,
    owners: currentActor.admin ? data.owners.length : 1,
    users: data.sites.some(site => site.uniqueUsers !== null)
      ? data.sites.reduce((sum, site) => sum + (site.uniqueUsers ?? 0), 0)
      : null,
    logins: data.sites.some(site => site.loginCount !== null)
      ? data.sites.reduce((sum, site) => sum + (site.loginCount ?? 0), 0)
      : null,
  };
  const siteRows = data.sites.map(site => {
    const reporting = site.reportingStatus === 'active'
      ? '<span class="badge">实时上报</span>'
      : site.reportingStatus === 'awaiting_first_event'
        ? '<span class="badge muted">等待首次登录</span>'
        : '<span class="badge muted">暂未接入统计</span>';
    const ownerCell = currentActor.admin
      ? `<form class="inline" method="post" action="${path(`/manage/sites/${encodeURIComponent(site.clientId)}/owner`)}">
          <input type="hidden" name="csrf" value="${managementCsrf(currentActor, `site-owner:${site.clientId}`)}">
          <input name="owner" value="${html(site.ownerUsername || '')}" placeholder="KAI 用户名" required>
          <button type="submit">保存</button>
        </form>`
      : html(site.ownerUsername || '—');
    return `<tr>
      <td><strong>${html(site.appOrigin.replace(/^https:\/\//, ''))}</strong><br><code>${html(site.clientId)}</code></td>
      <td>${site.mode === 'gateway' ? '手搓站网关' : 'New API / OIDC'}<br>${reporting}</td>
      <td>${ownerCell}</td><td>${site.uniqueUsers ?? '—'}</td><td>${site.loginCount ?? '—'}</td><td>${html(displayTime(site.lastLoginAt))}</td>
    </tr>`;
  }).join('');
  const ownerSection = currentActor.admin
    ? `<section class="section"><h2>入驻站长</h2><p>暂停只影响管理台访问，不会中断其网站。</p>
       <div class="table-wrap"><table><thead><tr><th>站长</th><th>状态</th><th>站点</th><th>登录用户</th><th>累计登录</th><th>操作</th></tr></thead><tbody>
       ${data.owners.map(owner => `<tr><td><strong>${html(owner.username)}</strong><br><span class="muted">${html(owner.displayName || '尚未首次登录')}</span></td>
         <td><span class="badge ${owner.status === 'active' ? '' : 'warn'}">${owner.status === 'active' ? '正常' : '已暂停'}</span></td>
         <td>${owner.siteCount}</td><td>${owner.uniqueUsers ?? '—'}</td><td>${owner.loginCount ?? '—'}</td><td>
         <form class="inline" method="post" action="${path(`/manage/owners/${encodeURIComponent(owner.username)}/status`)}">
           <input type="hidden" name="csrf" value="${managementCsrf(currentActor, `owner-status:${owner.username}`)}">
           <input type="hidden" name="status" value="${owner.status === 'active' ? 'suspended' : 'active'}">
           <button class="${owner.status === 'active' ? 'danger' : ''}" type="submit">${owner.status === 'active' ? '暂停' : '恢复'}</button>
         </form></td></tr>`).join('') || '<tr><td class="empty" colspan="6">暂无站长</td></tr>'}
       </tbody></table></div></section>`
    : '';
  const requestSection = currentActor.admin
    ? `<section class="section"><h2>最近接入记录</h2><div class="table-wrap"><table><thead><tr><th>站点</th><th>模式</th><th>状态</th><th>时间</th></tr></thead><tbody>
       ${data.recentRequests.map(row => `<tr><td>${html(row.app_origin)}<br><code>${html(row.client_id)}</code></td><td>${html(row.mode)}</td><td><span class="badge ${['failed','expired','rejected'].includes(row.status) ? 'warn' : ''}">${html(row.status)}</span>${row.error_message ? `<br><span class="muted">${html(row.error_message)}</span>` : ''}</td><td>${html(displayTime(row.created_at))}</td></tr>`).join('') || '<tr><td class="empty" colspan="4">暂无记录</td></tr>'}
       </tbody></table></div></section>`
    : '';
  sendHtml(res, 200, currentActor.admin ? 'Founder 管理台' : '站长工作台', `
    <div class="top"><div><p class="eyebrow">KAI UNIFIED LOGIN</p><h1>${currentActor.admin ? 'Founder 管理台' : '站长工作台'}</h1>
    <p>${html(currentActor.name || currentActor.username || 'KAI 用户')} · 数据由 KAI 服务端实时返回</p></div>
    <div class="nav-actions"><a href="https://log.kai.com/">接入新站点</a><a href="${path('/api/manage/summary')}">查看 JSON API</a></div></div>
    <div class="metrics"><div class="metric"><span>站点</span><strong>${metrics.sites}</strong></div><div class="metric"><span>${currentActor.admin ? '站长' : '当前身份'}</span><strong>${metrics.owners}</strong></div><div class="metric"><span>已上报用户</span><strong>${metrics.users ?? '—'}</strong></div><div class="metric"><span>已上报登录</span><strong>${metrics.logins ?? '—'}</strong></div></div>
    <section class="section"><h2>${currentActor.admin ? '全部站点' : '我的站点'}</h2><p>人数只统计网关确认成功的真实登录；未接入上报的站点会明确标注。</p>
    <div class="table-wrap"><table><thead><tr><th>站点</th><th>接入</th><th>站长</th><th>登录用户</th><th>累计登录</th><th>最后登录</th></tr></thead><tbody>
    ${siteRows || '<tr><td class="empty" colspan="6">暂无站点</td></tr>'}</tbody></table></div></section>
    ${ownerSection}${requestSection}`);
}

async function changeOwnerStatus(req, res, username) {
  const currentActor = await authorizeManagementActor(pool, actor(req));
  if (!currentActor.admin) throw Object.assign(new Error('仅 Founder 可以管理站长'), { status: 403 });
  const normalized = normalizeOwnerUsername(decodeURIComponent(username), { required: true });
  const body = await readForm(req);
  if (!managementCsrfValid(currentActor, `owner-status:${normalized}`, body.get('csrf'))) {
    throw Object.assign(new Error('管理页面已失效，请刷新后重试'), { status: 403 });
  }
  const status = body.get('status');
  if (!['active', 'suspended'].includes(status)) throw Object.assign(new Error('站长状态无效'), { status: 400 });
  await pool.query('UPDATE station_owners SET status=$2,updated_at=now() WHERE username=$1', [normalized, status]);
  redirect(res, path('/manage'));
}

async function changeSiteOwner(req, res, clientId) {
  const currentActor = await authorizeManagementActor(pool, actor(req));
  if (!currentActor.admin) throw Object.assign(new Error('仅 Founder 可以分配站点'), { status: 403 });
  if (!/^[a-z0-9][a-z0-9-]{1,50}$/.test(clientId)) throw Object.assign(new Error('Client ID 无效'), { status: 400 });
  const body = await readForm(req);
  if (!managementCsrfValid(currentActor, `site-owner:${clientId}`, body.get('csrf'))) {
    throw Object.assign(new Error('管理页面已失效，请刷新后重试'), { status: 403 });
  }
  const owner = normalizeOwnerUsername(body.get('owner'), { required: true });
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    await db.query('INSERT INTO station_owners(username) VALUES($1) ON CONFLICT(username) DO NOTHING', [owner]);
    const updated = await db.query(
      'UPDATE managed_sites SET owner_username=$2,updated_at=now() WHERE client_id=$1 RETURNING client_id',
      [clientId, owner],
    );
    if (!updated.rowCount) throw Object.assign(new Error('站点不存在'), { status: 404 });
    await db.query('COMMIT');
  } catch (error) {
    await db.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    db.release();
  }
  redirect(res, path('/manage'));
}

async function recordLoginEvent(req, res, clientId) {
  try {
    await recordSiteLoginEvent(pool, clientId, req.headers.authorization, await readJson(req));
    securityHeaders(res);
    res.writeHead(204);
    res.end();
  } catch (error) {
    if (Number.isInteger(error?.status)) {
      sendJson(res, error.status, { error: { code: error.code, message: error.message } });
      return;
    }
    throw error;
  }
}

async function downloadKit(req, res) {
  if (!DOWNLOAD_FILE || !DOWNLOAD_FILE.endsWith(`/${DOWNLOAD_NAME}`)) {
    sendJson(res, 404, { error: { code: 'DOWNLOAD_NOT_READY', message: '安装包尚未发布' } });
    return;
  }
  const info = await stat(DOWNLOAD_FILE);
  securityHeaders(res);
  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('Content-Length', String(info.size));
  res.setHeader('Content-Disposition', `attachment; filename="${DOWNLOAD_NAME}"`);
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.writeHead(200);
  createReadStream(DOWNLOAD_FILE).pipe(res);
}

const server = createServer(async (req, res) => {
  try {
    const current = new URL(req.url || '/', PUBLIC_ORIGIN.origin);
    if (current.pathname === path('/service-health') && req.method === 'GET') {
      await pool.query('SELECT 1');
      sendJson(res, 200, { ok: true, service: 'kai-enrollment-service' });
      return;
    }
    if (current.pathname === path(`/downloads/${DOWNLOAD_NAME}`) && req.method === 'GET') {
      await downloadKit(req, res);
      return;
    }
    if (current.pathname === path('/bootstrap/requests') && req.method === 'POST') {
      await createRequest(req, res);
      return;
    }
    const status = current.pathname.match(new RegExp(`^${BASE_PATH}/bootstrap/requests/([a-f0-9-]{36})/status$`));
    if (status && req.method === 'GET') {
      await requestStatus(req, res, status[1]);
      return;
    }
    const verification = current.pathname.match(new RegExp(`^${BASE_PATH}/bootstrap/requests/([a-f0-9-]{36})/verify$`));
    if (verification && req.method === 'POST') {
      await verifyRequest(req, res, verification[1]);
      return;
    }
    const consume = current.pathname.match(new RegExp(`^${BASE_PATH}/bootstrap/requests/([a-f0-9-]{36})/consume$`));
    if (consume && req.method === 'POST') {
      await consumeRequest(req, res, consume[1]);
      return;
    }
    const loginEvent = current.pathname.match(new RegExp(`^${BASE_PATH}/api/sites/([a-z0-9][a-z0-9-]{1,50})/login-events$`));
    if (loginEvent && req.method === 'POST') {
      await recordLoginEvent(req, res, loginEvent[1]);
      return;
    }
    const approval = current.pathname.match(new RegExp(`^${BASE_PATH}/approve/([a-f0-9-]{36})$`));
    if (approval && req.method === 'GET') {
      await approvalPage(req, res, approval[1]);
      return;
    }
    if (approval && req.method === 'POST') {
      await approveRequest(req, res, approval[1]);
      return;
    }
    if (current.pathname === path('/api/manage/summary') && req.method === 'GET') {
      await managementApi(req, res);
      return;
    }
    if (current.pathname === path('/manage') && req.method === 'GET') {
      await managementPage(req, res);
      return;
    }
    const ownerStatus = current.pathname.match(new RegExp(`^${BASE_PATH}/manage/owners/([^/]+)/status$`));
    if (ownerStatus && req.method === 'POST') {
      await changeOwnerStatus(req, res, ownerStatus[1]);
      return;
    }
    const siteOwner = current.pathname.match(new RegExp(`^${BASE_PATH}/manage/sites/([a-z0-9][a-z0-9-]{1,50})/owner$`));
    if (siteOwner && req.method === 'POST') {
      await changeSiteOwner(req, res, siteOwner[1]);
      return;
    }
    if ((current.pathname === BASE_PATH || current.pathname === `${BASE_PATH}/`) && req.method === 'GET') {
      redirect(res, path('/manage'));
      return;
    }
    sendJson(res, 404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  } catch (error) {
    const status = Number.isInteger(error?.status) ? error.status : 500;
    const message = status < 500 ? error.message : 'KAI 接入中心暂时不可用';
    sendJson(res, status, { error: { code: status < 500 ? 'INVALID_REQUEST' : 'SERVICE_ERROR', message } });
  }
});

const cleanup = setInterval(() => {
  pool.query(
    `UPDATE enrollment_requests
     SET status='expired',bundle_ciphertext=NULL
     WHERE status IN ('pending','verifying','provisioning','approved') AND expires_at<=now()`,
  ).catch(() => {});
}, 60_000);
cleanup.unref();

server.listen(PORT, HOST, () => {
  console.log(`KAI enrollment service listening on ${HOST}:${PORT}`);
});
