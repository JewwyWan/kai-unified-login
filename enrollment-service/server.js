import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import pg from 'pg';
import {
  approvalCsrfMatches,
  approvalCsrfToken,
  claimMatches,
  clientRepresentation,
  decryptJson,
  enrollmentActor,
  encryptJson,
  encryptionKey,
  html,
  normalizeEnrollmentRequest,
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
const DOWNLOAD_NAME = process.env.KAI_LOGIN_KIT_NAME || 'kai-login-kit-v1.3.4.tar.gz';
const REQUEST_TTL_MS = Number.parseInt(process.env.REQUEST_TTL_MS || '7200000', 10);
const MAX_BODY_BYTES = 24 * 1024;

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
main{width:min(760px,calc(100% - 28px));margin:8vh auto;padding:28px;background:#fff;border:1px solid #d9ddd9;border-radius:18px;box-shadow:0 20px 60px #24312b16}
h1{margin:0 0 8px;font-size:32px;letter-spacing:-.04em}p{color:#65716b}dl{display:grid;grid-template-columns:140px 1fr;gap:8px;margin:24px 0}dt{color:#65716b}dd{margin:0;font-weight:650;word-break:break-word}
a,button{display:inline-flex;min-height:42px;align-items:center;padding:0 15px;border-radius:10px;font:inherit;font-weight:750;text-decoration:none;cursor:pointer}
a{color:#075a43;background:#e6f5ed}button{color:#fff;background:#0b6b4f;border:0}.danger{background:#a33b2b}.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:22px}
.status{padding:12px 14px;border-radius:10px;background:#edf8f2;color:#075a43}.error{background:#fff0eb;color:#8b321f}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
@media(max-width:560px){main{margin:3vh auto;padding:20px}dl{grid-template-columns:1fr;gap:2px}dd{margin-bottom:10px}}
</style><main>${content}</main></html>`);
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
  const status = expired && ['pending', 'approved'].includes(row.status)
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
      consumedAt: row.consumed_at,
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
  const id = randomUUID();
  const expiresAt = new Date(Date.now() + REQUEST_TTL_MS);
  await pool.query(
    `INSERT INTO enrollment_requests
      (id,mode,client_id,app_origin,callback_path,claim_hash,status,expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,'pending',$7)`,
    [id, value.mode, value.clientId, value.appOrigin, value.callbackPath, value.claimHash, expiresAt],
  );
  sendJson(res, 201, {
    requestId: id,
    approvalUrl: `${PUBLIC_ORIGIN.origin}${path(`/approve/${id}`)}`,
    expiresAt: expiresAt.toISOString(),
  });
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
    if (row.status === 'pending' || row.status === 'provisioning') {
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
      "UPDATE enrollment_requests SET status='consumed',consumed_at=now(),bundle_ciphertext=NULL WHERE id=$1",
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

  let registration;
  try {
    registration = await registerClient(row);
    const bundle = {
      version: 1,
      mode: row.mode,
      issuer: ISSUER,
      clientId: row.client_id,
      clientSecret: registration.secret,
      appOrigin: row.app_origin,
      callbackPath: row.callback_path,
    };
    await pool.query(
      `UPDATE enrollment_requests
       SET status='approved',bundle_ciphertext=$2,registration_ciphertext=$3,
           approved_by=$4,approved_at=now()
       WHERE id=$1`,
      [
        id,
        encryptJson(bundle, MASTER_KEY),
        encryptJson({ token: registration.registrationAccessToken }, MASTER_KEY),
        `${approvalActor.issuer}|${approvalActor.subject}`,
      ],
    );
    sendHtml(
      res,
      200,
      '审批完成',
      `<h1>审批完成</h1><p class="status">Client 已创建。目标服务器现在可以领取一次性配置。</p>
       <dl><dt>Client ID</dt><dd><code>${html(row.client_id)}</code></dd><dt>站点</dt><dd>${html(row.app_origin)}</dd></dl>
       <p>此页面不会显示 Client Secret。</p>`,
    );
  } catch (error) {
    await deleteRegisteredClient(row.client_id, registration?.registrationAccessToken);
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

async function dashboard(req, res) {
  if (!actor(req).admin) {
    sendJson(res, 403, { error: { code: 'ADMIN_REQUIRED', message: '全局接入列表仅限管理员' } });
    return;
  }
  const result = await pool.query(
    `SELECT id,client_id,app_origin,mode,status,expires_at,created_at
     FROM enrollment_requests
     ORDER BY CASE WHEN status='pending' AND expires_at>now() THEN 0 ELSE 1 END, created_at DESC
     LIMIT 30`,
  );
  const rows = result.rows.map(row => `<li>
    <a href="${path(`/approve/${row.id}`)}">${html(row.client_id)} · ${html(row.app_origin)}</a>
    <span> ${html(row.mode)} / ${html(row.status)} / ${html(new Date(row.created_at).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' }))}</span>
  </li>`).join('');
  sendHtml(res, 200, '管理员审批中心', `<h1>KAI 管理员审批中心</h1>
    <p>统一审批各服务器发起的一次性接入请求。普通 KAI 用户无权进入。</p>
    <ul>${rows || '<li>暂无请求</li>'}</ul>`);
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
    const consume = current.pathname.match(new RegExp(`^${BASE_PATH}/bootstrap/requests/([a-f0-9-]{36})/consume$`));
    if (consume && req.method === 'POST') {
      await consumeRequest(req, res, consume[1]);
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
    if ((current.pathname === BASE_PATH || current.pathname === `${BASE_PATH}/`) && req.method === 'GET') {
      await dashboard(req, res);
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
     WHERE status IN ('pending','approved') AND expires_at<=now()`,
  ).catch(() => {});
}, 60_000);
cleanup.unref();

server.listen(PORT, HOST, () => {
  console.log(`KAI enrollment service listening on ${HOST}:${PORT}`);
});
