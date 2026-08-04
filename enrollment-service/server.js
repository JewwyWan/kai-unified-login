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
  siteMemberData,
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
 :root{color-scheme:light;--ink:#17201c;--muted:#65716b;--line:#dfe5e1;--paper:#fff;--wash:#f4f6f5;--brand:#096b50;--brand-soft:#e9f5ef;--warn:#9a3b2c}
 *{box-sizing:border-box}body{margin:0;background:var(--wash);color:var(--ink);font:15px/1.6 system-ui,-apple-system,"Segoe UI","Noto Sans SC",sans-serif}main{width:min(1240px,calc(100% - 32px));margin:32px auto;padding:28px;background:var(--paper);border:1px solid #d9dfdc;border-radius:18px;box-shadow:0 18px 50px #24312b12}
 h1,h2,h3{line-height:1.2}h1{margin:0 0 8px;font-size:clamp(28px,4vw,38px);letter-spacing:-.04em}h2{margin:0;font-size:20px}h3{margin:0;font-size:15px}p{color:var(--muted)}dl{display:grid;grid-template-columns:140px 1fr;gap:8px;margin:24px 0}dt{color:var(--muted)}dd{margin:0;font-weight:650;word-break:break-word}
  a,button{display:inline-flex;min-height:42px;align-items:center;padding:0 15px;border-radius:10px;font:inherit;font-weight:720;text-decoration:none;cursor:pointer}a{color:#075a43;background:var(--brand-soft)}button{color:#fff;background:var(--brand);border:0}.danger{background:#a33b2b}.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:22px}a:focus-visible,button:focus-visible,input:focus-visible,.table-wrap:focus-visible{outline:3px solid #e2a93b;outline-offset:2px}.skip{position:fixed;z-index:10;left:16px;top:0;transform:translateY(-120%)}.skip:focus{transform:translateY(12px)}
 .status{padding:12px 14px;border-radius:10px;background:#edf8f2;color:#075a43}.error{background:#fff0eb;color:#8b321f}code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.eyebrow{margin:0 0 6px;color:#087152;font-size:12px;font-weight:800;letter-spacing:.12em}.muted{color:#748079}.empty{padding:28px;text-align:center;color:#748079}
  .manage-shell{display:grid;grid-template-columns:220px minmax(0,1fr);gap:30px}.manage-side{align-self:start;position:sticky;top:24px;min-height:calc(100vh - 114px);padding:4px 22px 4px 2px;border-right:1px solid var(--line)}.brand{display:flex;align-items:center;gap:10px;margin-bottom:30px;font-size:17px;font-weight:800}.brand-mark{display:grid;place-items:center;width:34px;height:34px;border-radius:11px;background:var(--ink);color:#fff;font-size:13px}.side-nav{display:grid;gap:5px}.side-nav a{min-height:40px;padding:0 12px;background:transparent;color:#55615b;font-weight:650}.side-nav a:hover,.side-nav a[aria-current="page"]{background:var(--brand-soft);color:var(--brand)}.nav-count{display:inline-grid;place-items:center;min-width:22px;height:22px;margin-left:auto;padding:0 6px;border-radius:999px;background:#dcefe6;color:var(--brand);font-size:12px}.side-nav a[aria-current="page"] .nav-count{background:var(--brand);color:#fff}.side-note{margin-top:28px;padding:14px;border-radius:12px;background:#f7f9f8;font-size:13px}.side-note strong{display:block;color:var(--ink)}.manage-main{min-width:0}.page-top{display:flex;justify-content:space-between;gap:20px;align-items:flex-start}.page-top p{max-width:700px;margin:8px 0 0}.role-chip{display:inline-flex;white-space:nowrap;padding:7px 11px;border:1px solid #cce1d7;border-radius:999px;color:var(--brand);background:#f4fbf7;font-weight:750}.nav-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:18px}.nav-actions a.secondary{color:#47534d;background:#f0f2f1}
  .metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:26px 0}.metric{padding:17px 18px;border:1px solid var(--line);border-radius:14px;background:#fbfcfb}.metric span{display:block;color:var(--muted);font-size:13px}.metric strong{display:block;margin-top:5px;font-size:27px;letter-spacing:-.03em}.task-banner{display:flex;justify-content:space-between;gap:20px;align-items:center;margin:24px 0;padding:18px 20px;border:1px solid #cce1d7;border-radius:15px;background:#f4fbf7}.task-banner h2{font-size:17px}.task-banner p{margin:4px 0 0}.task-banner.is-empty{border-color:var(--line);background:#f7f9f8}.section{margin-top:28px;scroll-margin-top:22px}.section-head{display:flex;justify-content:space-between;gap:16px;align-items:end;margin-bottom:12px}.section-head p{max-width:720px;margin:6px 0 0}.panel{padding:18px;border:1px solid var(--line);border-radius:15px;background:#fff}.request-list{display:grid;gap:12px}.request-card{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:18px;align-items:center;padding:18px;border:1px solid var(--line);border-radius:15px;background:#fff}.request-card h3{font-size:17px}.request-card p{margin:4px 0 0}.request-meta{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:10px;color:var(--muted);font-size:13px}.privacy-note{display:flex;gap:10px;margin:0 0 14px;padding:12px 14px;border-radius:11px;background:#f7f9f8;color:#59665f;font-size:13px}.privacy-note strong{color:var(--ink)}
 .table-wrap{overflow:auto;border:1px solid var(--line);border-radius:14px}.table-hint{display:none;margin:0 0 8px;font-size:12px}table{width:100%;border-collapse:collapse;min-width:760px}th,td{padding:13px 14px;text-align:left;border-bottom:1px solid #e8ece9;vertical-align:top}th{color:#56635d;background:#f7f9f7;font-size:12px;letter-spacing:.03em}tr:last-child td{border-bottom:0}td strong{color:var(--ink)}.cell-link{display:inline;margin:0;padding:0;background:transparent;color:var(--brand);font-weight:800}.detail-link{min-height:30px;margin-top:6px;padding:0 9px;font-size:12px}.badge{display:inline-flex;padding:3px 8px;border-radius:999px;background:#edf8f2;color:#075a43;font-size:12px;font-weight:750}.badge.muted{background:#f1f2f1;color:#626b67}.badge.warn{background:#fff0eb;color:#8b321f}form.inline{display:flex;gap:6px;align-items:center}input,select{min-height:38px;border:1px solid #cfd7d2;border-radius:8px;padding:0 9px;font:inherit;max-width:180px}.member-id{font-size:13px;letter-spacing:.03em}.back-link{margin-bottom:20px;background:transparent;padding:0;color:var(--brand)}
 @media(max-width:900px){main{margin:16px auto;padding:20px}.manage-shell{grid-template-columns:1fr;gap:22px}.manage-side{position:static;min-height:0;padding:0 0 18px;border-right:0;border-bottom:1px solid var(--line)}.brand{margin-bottom:14px}.side-nav{display:flex;overflow:auto}.side-nav a{white-space:nowrap}.side-note{display:none}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
  @media(max-width:560px){main{width:100%;margin:0;padding:18px;border:0;border-radius:0;box-shadow:none}.page-top,.section-head{display:block}.role-chip{margin-top:14px}.metrics{grid-template-columns:1fr 1fr}.metric{padding:14px}.metric strong{font-size:23px}.nav-actions a{flex:1;justify-content:center}.task-banner,.request-card{display:block}.task-banner a,.request-card>a{width:100%;justify-content:center;margin-top:14px}dl{grid-template-columns:1fr;gap:2px}dd{margin-bottom:10px}form.inline{align-items:stretch;flex-direction:column}input,select{max-width:none}.table-hint{display:block}.table-wrap{margin-right:-18px;border-right:0;border-radius:12px 0 0 12px}}
 @media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
 </style><a class="skip" href="#main-content">跳到主要内容</a><main id="main-content">${content}</main></html>`);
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
  sendHtml(
    res,
    200,
    '审批站点接入',
    `<a class="back-link" href="${path('/manage/requests')}">← 返回接入记录</a>${requestDetails(row)}${actions}`,
  );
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
    sendHtml(
      res,
      200,
      '已拒绝',
      `<a class="back-link" href="${path('/manage/requests')}">← 返回接入记录</a><h1>已拒绝</h1><p>目标服务器无法领取任何 Client 凭据。</p>`,
    );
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
       `<a class="back-link" href="${path('/manage/requests')}">← 返回接入记录</a><h1>审批完成</h1><p class="status">Client 已创建。目标服务器现在可以领取一次性配置。</p>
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
       `<a class="back-link" href="${path('/manage/requests')}">← 返回接入记录</a><h1>创建失败</h1><p class="status error">${html(error?.message || '中央 Client 创建失败')}</p>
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

function requestStatusLabel(status) {
  return ({
    pending: '待审批',
    verifying: '验证中',
    provisioning: '创建中',
    approved: '已通过，待领取',
    consumed: '已完成',
    rejected: '已拒绝',
    expired: '已过期',
    failed: '失败',
  })[status] || status;
}

function requestModeLabel(mode) {
  return mode === 'gateway' ? '手搓站网关' : 'New API / OIDC';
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

async function siteMembersApi(req, res, clientId) {
  const currentActor = await authorizeManagementActor(pool, actor(req));
  const data = await siteMemberData(pool, currentActor, clientId);
  sendJson(res, 200, data);
}

function managementSidebar(currentActor, currentPage = 'overview', activeCount = 0, pendingCount = 0) {
  const founder = currentActor.admin;
  const overviewCurrent = currentPage === 'overview' ? ' aria-current="page"' : '';
  const memberCurrent = currentPage === 'members' ? ' aria-current="page"' : '';
  const requestsCurrent = currentPage === 'requests' ? ' aria-current="page"' : '';
  return `<aside class="manage-side" aria-label="管理台导航">
    <div class="brand"><span class="brand-mark" aria-hidden="true">KAI</span><span>KAI 账号中心</span></div>
    <nav class="side-nav">
      <a href="${path('/manage')}"${overviewCurrent}>总览</a>
      <a href="${path('/manage')}#sites"${memberCurrent}>${founder ? '网站管理' : '我的网站'}</a>
      ${founder ? `<a href="${path('/manage')}#owners">站长管理</a><a href="${path('/manage/requests')}"${requestsCurrent}>接入记录<span class="nav-count" aria-label="${activeCount} 条正在接入">${activeCount}</span></a>` : ''}
    </nav>
    <div class="side-note"><strong>权限边界</strong>${founder
    ? 'Founder 可查看全部网站并分配站长；不能在此删除 KAI 用户。'
    : '你只能查看名下网站；用户凭据和其他网站数据均不可见。'}</div>
  </aside>`;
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
          <input name="owner" value="${html(site.ownerUsername || '')}" placeholder="KAI 用户名" aria-label="为 ${html(site.appOrigin)} 分配站长 KAI 用户名" required>
          <button type="submit">保存</button>
        </form>`
      : html(site.ownerUsername || '—');
    const memberLink = ['active', 'awaiting_first_event'].includes(site.reportingStatus)
      ? `<a class="detail-link" href="${path(`/manage/sites/${encodeURIComponent(site.clientId)}`)}">查看用户记录</a>`
      : '<span class="muted">统计未配置</span>';
    return `<tr>
      <td><strong>${html(site.appOrigin.replace(/^https:\/\//, ''))}</strong><br><code>${html(site.clientId)}</code><br>${memberLink}</td>
      <td>${site.mode === 'gateway' ? '手搓站网关' : 'New API / OIDC'}<br>${reporting}</td>
      <td>${ownerCell}</td><td>${site.uniqueUsers ?? '—'}</td><td>${site.loginCount ?? '—'}</td><td>${html(displayTime(site.lastLoginAt))}</td>
    </tr>`;
  }).join('');
  const ownerSection = currentActor.admin
    ? `<section class="section" id="owners"><div class="section-head"><div><h2>站长与网站归属</h2><p>Founder 可调整管理权限；暂停只影响该站长进入本管理台，不会中断网站的统一登录。</p></div></div>
       <p class="table-hint">可横向滑动或用键盘方向键查看完整信息</p><div class="table-wrap" tabindex="0" aria-label="站长与网站归属表"><table><thead><tr><th>站长</th><th>状态</th><th>站点</th><th>登录用户</th><th>累计登录</th><th>操作</th></tr></thead><tbody>
       ${data.owners.map(owner => `<tr><td><strong>${html(owner.username)}</strong><br><span class="muted">${html(owner.displayName || '尚未首次登录')}</span></td>
         <td><span class="badge ${owner.status === 'active' ? '' : 'warn'}">${owner.status === 'active' ? '正常' : '已暂停'}</span></td>
         <td>${owner.siteCount}</td><td>${owner.uniqueUsers ?? '—'}</td><td>${owner.loginCount ?? '—'}</td><td>
         <form class="inline" method="post" action="${path(`/manage/owners/${encodeURIComponent(owner.username)}/status`)}">
           <input type="hidden" name="csrf" value="${managementCsrf(currentActor, `owner-status:${owner.username}`)}">
           <input type="hidden" name="status" value="${owner.status === 'active' ? 'suspended' : 'active'}">
           <button class="${owner.status === 'active' ? 'danger' : ''}" type="submit" aria-label="${owner.status === 'active' ? '暂停' : '恢复'}站长 ${html(owner.username)}">${owner.status === 'active' ? '暂停' : '恢复'}</button>
         </form></td></tr>`).join('') || '<tr><td class="empty" colspan="6">暂无站长</td></tr>'}
       </tbody></table></div></section>`
    : '';
  const approvalCallout = currentActor.admin
    ? `<section class="task-banner${data.activeRequests.length || data.pendingRequests.length ? '' : ' is-empty'}" aria-labelledby="approval-summary-title"><div><h2 id="approval-summary-title">${data.pendingRequests.length ? `有 ${data.pendingRequests.length} 条旧版申请需要应急审批` : data.activeRequests.length ? `有 ${data.activeRequests.length} 个网站正在自动接入` : '当前没有正在进行的接入任务'}</h2><p>${data.pendingRequests.length ? '仅旧版 pending 申请需要 Founder 处理；请先核对域名和回调路径。' : '新版接入会在 HTTPS 域名证明通过后自动创建 Client，不需要 Founder 手动批准。'}</p></div><a href="${path('/manage/requests')}">${data.pendingRequests.length ? '处理旧版申请' : '查看接入状态'}</a></section>`
    : '';
  sendHtml(res, 200, currentActor.admin ? 'Founder 管理台' : '站长工作台', `
    <div class="manage-shell">${managementSidebar(currentActor, 'overview', data.activeRequests.length, data.pendingRequests.length)}<div class="manage-main">
      <header class="page-top"><div><p class="eyebrow">KAI UNIFIED LOGIN</p><h1>账号与网站</h1>
      <p>你好，${html(currentActor.name || currentActor.username || 'KAI 用户')}。这里汇总统一登录已接入的网站、站长归属和各站用户活动。</p></div>
      <span class="role-chip">${currentActor.admin ? 'Founder 全局视图' : '站长 · 仅名下网站'}</span></header>
       <div class="nav-actions"><a href="https://log.kai.com/">接入新网站</a><a class="secondary" href="${path('/api/manage/summary')}">JSON API</a></div>
       ${approvalCallout}
       <div class="metrics" aria-label="管理数据概览"><div class="metric"><span>${currentActor.admin ? '全部网站' : '名下网站'}</span><strong>${metrics.sites}</strong></div><div class="metric"><span>${currentActor.admin ? '已登记站长' : '当前权限'}</span><strong>${currentActor.admin ? metrics.owners : '站长'}</strong></div><div class="metric"><span>站点用户记录</span><strong>${metrics.users ?? '—'}</strong></div><div class="metric"><span>累计登录</span><strong>${metrics.logins ?? '—'}</strong></div></div>
      <section class="section" id="sites"><div class="section-head"><div><h2>${currentActor.admin ? '网站组合' : '我的网站'}</h2><p>用户数来自网站在 KAI 登录成功后的匿名上报；同一 KAI 账号在不同网站会分别形成一条站点记录。</p></div></div>
      <div class="privacy-note"><span aria-hidden="true">ⓘ</span><span><strong>这里的“首次接入”不是全局账号注册时间。</strong> 后台不向站长公开密码、Passkey、Token，也不提供删除中央 KAI 账号的操作。</span></div>
      <p class="table-hint">可横向滑动或用键盘方向键查看完整信息</p><div class="table-wrap" tabindex="0" aria-label="网站组合表"><table><thead><tr><th>网站</th><th>接入状态</th><th>站长</th><th>用户记录</th><th>累计登录</th><th>最近活动</th></tr></thead><tbody>
      ${siteRows || '<tr><td class="empty" colspan="6">暂无网站</td></tr>'}</tbody></table></div></section>
       ${ownerSection}
    </div></div>`);
}

async function managementRequestsPage(req, res) {
  let currentActor;
  try {
    currentActor = await authorizeManagementActor(pool, actor(req));
  } catch (error) {
    sendHtml(res, error?.status || 403, '暂无审批权限', `<h1>暂无审批权限</h1><p>${html(error.message)}</p>`);
    return;
  }
  if (!currentActor.admin) {
    sendHtml(res, 403, '暂无审批权限', '<h1>暂无审批权限</h1><p>只有 Founder 可以审批新网站接入；站长无需处理这一步。</p>');
    return;
  }

  const data = await managementData(pool, currentActor);
  const activeCards = data.activeRequests.map(row => `<article class="request-card">
    <div><h3>${html(row.app_origin.replace(/^https:\/\//, ''))}</h3><p><code>${html(row.client_id)}</code></p>
    <div class="request-meta"><span class="badge">${html(requestStatusLabel(row.status))}</span><span>${html(requestModeLabel(row.mode))}</span><span>回调 <code>${html(row.callback_path)}</code></span><span>有效至 ${html(displayTime(row.expires_at))}</span></div></div>
    <span class="muted">自动处理中</span>
  </article>`).join('');
  const pendingCards = data.pendingRequests.map(row => `<article class="request-card">
    <div><h3>${html(row.app_origin.replace(/^https:\/\//, ''))}</h3><p><code>${html(row.client_id)}</code></p>
    <div class="request-meta"><span>${html(requestModeLabel(row.mode))}</span><span>回调 <code>${html(row.callback_path)}</code></span><span>站长 ${html(row.owner_username || '未填写')}</span><span>有效至 ${html(displayTime(row.expires_at))}</span></div></div>
    <a href="${path(`/approve/${row.id}`)}" aria-label="查看并审批 ${html(row.app_origin)}">查看并审批</a>
  </article>`).join('');
  const historyRows = data.recentRequests.map(row => {
    const warning = ['failed', 'expired', 'rejected'].includes(row.status) ? ' warn' : '';
    const stillPending = row.status === 'pending' && new Date(row.expires_at).getTime() > Date.now();
    return `<tr><td><strong>${html(row.app_origin.replace(/^https:\/\//, ''))}</strong><br><code>${html(row.client_id)}</code></td><td>${html(requestModeLabel(row.mode))}</td><td><span class="badge${warning}">${html(requestStatusLabel(row.status))}</span>${row.error_message ? `<br><span class="muted">${html(row.error_message)}</span>` : ''}</td><td>${html(displayTime(row.created_at))}</td><td>${stillPending ? `<a class="detail-link" href="${path(`/approve/${row.id}`)}">审批</a>` : '—'}</td></tr>`;
  }).join('');

  sendHtml(res, 200, '接入状态与记录', `
    <div class="manage-shell">${managementSidebar(currentActor, 'requests', data.activeRequests.length, data.pendingRequests.length)}<div class="manage-main">
      <header class="page-top"><div><p class="eyebrow">KAI UNIFIED LOGIN</p><h1>接入状态与记录</h1>
      <p>新版接入在 HTTPS 域名证明通过后自动创建 Client，不需要管理员人工批准；这里只展示进度与结果。</p></div>
      <span class="role-chip">${data.activeRequests.length} 个进行中</span></header>
      <section class="section" aria-labelledby="active-title"><div class="section-head"><div><h2 id="active-title">自动接入进度</h2><p>正常顺序为“验证域名 → 自动创建 → 等待目标服务器领取 → 已完成”。</p></div></div>
      ${activeCards || '<div class="panel empty"><strong>当前没有正在接入的网站</strong><p>如果接入 AI 说“等待管理员审批”，说明它没有按最新版流程继续：应完成域名证明并执行 complete，而不是让你来后台找按钮。</p></div>'}</section>
      ${data.pendingRequests.length ? `<section class="section" aria-labelledby="pending-title"><div class="section-head"><div><h2 id="pending-title">旧版应急审批</h2><p>只有历史 pending 请求会出现在这里；进入详情后可通过或拒绝。</p></div></div>${pendingCards}</section>` : ''}
      <section class="section" aria-labelledby="history-title"><div class="section-head"><div><h2 id="history-title">最近接入记录</h2><p>用于区分已完成、已过期、已拒绝和失败的申请；这里不显示 Client Secret。</p></div></div>
      <p class="table-hint">可横向滑动或用键盘方向键查看完整信息</p><div class="table-wrap" tabindex="0" aria-label="最近接入记录表"><table><thead><tr><th>站点</th><th>模式</th><th>状态</th><th>发起时间</th><th>操作</th></tr></thead><tbody>${historyRows || '<tr><td class="empty" colspan="5">暂无接入记录</td></tr>'}</tbody></table></div></section>
    </div></div>`);
}

async function siteMembersPage(req, res, clientId) {
  let currentActor;
  try {
    currentActor = await authorizeManagementActor(pool, actor(req));
    const data = await siteMemberData(pool, currentActor, clientId);
    const reporting = data.site.reportingStatus === 'active'
      ? '<span class="badge">实时上报</span>'
      : data.site.reportingStatus === 'awaiting_first_event'
        ? '<span class="badge muted">等待首次登录</span>'
        : '<span class="badge muted">统计未配置</span>';
    const memberRows = data.members?.map(member => `<tr>
      <td><code class="member-id">${html(member.memberId)}</code></td>
      <td>${html(displayTime(member.firstSeenAt))}</td>
      <td>${html(displayTime(member.lastSeenAt))}</td>
      <td>${member.loginCount}</td>
    </tr>`).join('') || '';
    const membersPanel = data.members === null
      ? '<div class="panel empty">该网站尚未配置服务器端统计上报，因此不能展示用户记录。</div>'
      : `<div class="privacy-note"><span aria-hidden="true">ⓘ</span><span><strong>成员编号只在当前网站内有效。</strong> 它由匿名登录键二次派生，不能用于跨网站识别用户，也不暴露邮箱、密码或 Passkey。</span></div>
         <p class="table-hint">可横向滑动或用键盘方向键查看完整信息</p><div class="table-wrap" tabindex="0" aria-label="网站接入用户表"><table><thead><tr><th>站内匿名成员</th><th>首次接入</th><th>最近登录</th><th>登录次数</th></tr></thead><tbody>
         ${memberRows || '<tr><td class="empty" colspan="4">尚无用户完成 KAI 登录</td></tr>'}</tbody></table></div>
         ${data.totalMembers > (data.members?.length || 0) ? `<p class="muted">当前显示最近活跃的 ${data.members.length} 条，共 ${data.totalMembers} 条。</p>` : ''}`;
    sendHtml(res, 200, `${data.site.appOrigin.replace(/^https:\/\//, '')} 用户记录`, `
      <div class="manage-shell">${managementSidebar(currentActor, 'members')}<div class="manage-main">
        <a class="back-link" href="${path('/manage')}#sites">← 返回网站列表</a>
        <header class="page-top"><div><p class="eyebrow">网站用户记录</p><h1>${html(data.site.appOrigin.replace(/^https:\/\//, ''))}</h1>
        <p><code>${html(data.site.clientId)}</code> · ${reporting} · 站长 ${html(data.site.ownerUsername || '未分配')}</p></div>
        <span class="role-chip">${currentActor.admin ? 'Founder 全局视图' : '站长视图'}</span></header>
        <div class="nav-actions"><a class="secondary" href="${path(`/api/manage/sites/${encodeURIComponent(data.site.clientId)}/members`)}">本页 JSON API</a></div>
        <div class="metrics" aria-label="网站用户概览"><div class="metric"><span>用户记录</span><strong>${data.totalMembers ?? '—'}</strong></div><div class="metric"><span>累计登录</span><strong>${data.totalLogins ?? '—'}</strong></div><div class="metric"><span>最近活动</span><strong style="font-size:15px">${html(displayTime(data.latestActivityAt))}</strong></div><div class="metric"><span>网站状态</span><strong style="font-size:18px">${data.site.status === 'active' ? '正常' : '已暂停'}</strong></div></div>
        <section class="section"><div class="section-head"><div><h2>接入用户</h2><p>“首次接入”表示该账号第一次在这个网站成功完成 KAI 登录，不代表 KAI 账号的全局创建日期。</p></div></div>${membersPanel}</section>
      </div></div>`);
  } catch (error) {
    sendHtml(res, error?.status || 403, '无法查看网站', `<h1>无法查看网站</h1><p class="status error">${html(error.message)}</p><div class="actions"><a href="${path('/manage')}">返回管理台</a></div>`);
  }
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
    const siteMembersApiRoute = current.pathname.match(new RegExp(`^${BASE_PATH}/api/manage/sites/([a-z0-9][a-z0-9-]{1,50})/members$`));
    if (siteMembersApiRoute && req.method === 'GET') {
      await siteMembersApi(req, res, siteMembersApiRoute[1]);
      return;
    }
    if (current.pathname === path('/manage') && req.method === 'GET') {
      await managementPage(req, res);
      return;
    }
    if (current.pathname === path('/manage/requests') && req.method === 'GET') {
      await managementRequestsPage(req, res);
      return;
    }
    const siteMembersPageRoute = current.pathname.match(new RegExp(`^${BASE_PATH}/manage/sites/([a-z0-9][a-z0-9-]{1,50})$`));
    if (siteMembersPageRoute && req.method === 'GET') {
      await siteMembersPage(req, res, siteMembersPageRoute[1]);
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
