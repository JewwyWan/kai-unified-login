import { createHash } from 'node:crypto';
import { claimMatches } from './lib.js';

function serviceError(status, code, message) {
  return Object.assign(new Error(message), { status, code });
}

export async function claimProvisioningRequest(pool, id) {
  const claimed = await pool.query(
    `UPDATE enrollment_requests
     SET status='provisioning',verified_at=now(),error_message=NULL
     WHERE id=$1 AND status='verifying' AND expires_at>now()
     RETURNING *`,
    [id],
  );
  return claimed.rows[0] || null;
}

export async function authorizeManagementActor(pool, currentActor) {
  if (!currentActor.authenticated) {
    throw serviceError(401, 'AUTH_REQUIRED', '请先使用 KAI 账号登录');
  }
  if (currentActor.admin) return currentActor;
  if (!currentActor.username) {
    throw serviceError(403, 'OWNER_USERNAME_REQUIRED', 'KAI 账号缺少可用用户名');
  }

  await pool.query(
    `UPDATE station_owners
     SET issuer=$2,subject=$3,display_name=$4,email=$5,updated_at=now()
     WHERE username=$1 AND issuer IS NULL AND subject IS NULL`,
    [
      currentActor.username,
      currentActor.issuer,
      currentActor.subject,
      currentActor.name || null,
      currentActor.email || null,
    ],
  ).catch(error => {
    if (error?.code !== '23505') throw error;
  });
  const result = await pool.query(
    'SELECT * FROM station_owners WHERE username=$1',
    [currentActor.username],
  );
  const owner = result.rows[0];
  if (!owner) throw serviceError(403, 'NO_MANAGED_SITES', '当前账号尚未分配站点');
  if (owner.status !== 'active') throw serviceError(403, 'OWNER_SUSPENDED', '站长管理权限已暂停');
  if (owner.issuer !== currentActor.issuer || owner.subject !== currentActor.subject) {
    throw serviceError(403, 'OWNER_IDENTITY_MISMATCH', '该站长用户名已绑定其他 KAI 身份');
  }
  await pool.query(
    `UPDATE station_owners SET display_name=$2,email=$3,updated_at=now() WHERE username=$1`,
    [currentActor.username, currentActor.name || null, currentActor.email || null],
  );
  return currentActor;
}

export async function managementData(pool, currentActor) {
  const ownerFilter = currentActor.admin ? null : currentActor.username;
  const sitesResult = await pool.query(
    `SELECT s.client_id,s.app_origin,s.mode,s.owner_username,s.status,s.reporting_status,
            s.created_at,COUNT(u.user_key)::int AS unique_users,
            COALESCE(SUM(u.login_count),0)::bigint AS login_count,
            MAX(u.last_seen_at) AS last_login_at
     FROM managed_sites s
     LEFT JOIN site_login_users u ON u.client_id=s.client_id
     WHERE ($1::text IS NULL OR s.owner_username=$1)
     GROUP BY s.client_id
     ORDER BY s.created_at DESC`,
    [ownerFilter],
  );
  const sites = sitesResult.rows.map(row => {
    const statsConfigured = ['active', 'awaiting_first_event'].includes(row.reporting_status);
    return {
      clientId: row.client_id,
      appOrigin: row.app_origin,
      mode: row.mode,
      ownerUsername: row.owner_username,
      status: row.status,
      reportingStatus: row.reporting_status,
      createdAt: row.created_at,
      uniqueUsers: statsConfigured ? Number(row.unique_users || 0) : null,
      loginCount: statsConfigured ? Number(row.login_count || 0) : null,
      lastLoginAt: statsConfigured ? row.last_login_at : null,
    };
  });
  const owners = currentActor.admin
    ? (await pool.query(
      `SELECT o.username,o.display_name,o.status,COUNT(DISTINCT s.client_id)::int AS site_count,
              COUNT(DISTINCT s.client_id) FILTER (
                WHERE s.reporting_status IN ('active','awaiting_first_event')
              )::int AS reporting_site_count,
              COUNT(u.user_key)::int AS unique_users,
              COALESCE(SUM(u.login_count),0)::bigint AS login_count,
              MAX(u.last_seen_at) AS last_login_at
       FROM station_owners o
       LEFT JOIN managed_sites s ON s.owner_username=o.username
       LEFT JOIN site_login_users u ON u.client_id=s.client_id
       GROUP BY o.username
       ORDER BY o.created_at DESC`,
    )).rows.map(row => {
      const statsConfigured = Number(row.reporting_site_count || 0) > 0;
      return {
        username: row.username,
        displayName: row.display_name,
        status: row.status,
        siteCount: Number(row.site_count || 0),
        uniqueUsers: statsConfigured ? Number(row.unique_users || 0) : null,
        loginCount: statsConfigured ? Number(row.login_count || 0) : null,
        lastLoginAt: statsConfigured ? row.last_login_at : null,
      };
    })
    : [];
  const pendingRequests = currentActor.admin
    ? (await pool.query(
      `SELECT id,client_id,app_origin,callback_path,mode,status,owner_username,
              error_message,created_at,expires_at,approved_at,consumed_at
       FROM enrollment_requests
       WHERE status='pending' AND expires_at>now()
       ORDER BY created_at ASC`,
    )).rows
    : [];
  const activeRequests = currentActor.admin
    ? (await pool.query(
      `SELECT id,client_id,app_origin,callback_path,mode,status,owner_username,
              error_message,created_at,expires_at,approved_at,consumed_at
       FROM enrollment_requests
       WHERE status IN ('verifying','provisioning','approved') AND expires_at>now()
       ORDER BY created_at ASC`,
    )).rows
    : [];
  const recentRequests = currentActor.admin
    ? (await pool.query(
      `SELECT id,client_id,app_origin,callback_path,mode,status,owner_username,
              error_message,created_at,expires_at,approved_at,consumed_at
       FROM enrollment_requests ORDER BY created_at DESC LIMIT 50`,
    )).rows
    : [];
  return { sites, owners, activeRequests, pendingRequests, recentRequests };
}

function siteMemberAlias(clientId, userKey) {
  const digest = createHash('sha256')
    .update(`${clientId}\u0000${userKey}`)
    .digest('hex')
    .slice(0, 12)
    .toUpperCase();
  return `KAI-${digest}`;
}

export async function siteMemberData(pool, currentActor, clientId, { limit = 100 } = {}) {
  if (!/^[a-z0-9][a-z0-9-]{1,50}$/.test(clientId)) {
    throw serviceError(404, 'SITE_NOT_FOUND', '站点不存在');
  }
  const ownerFilter = currentActor.admin ? null : currentActor.username;
  const siteResult = await pool.query(
    `SELECT client_id,app_origin,mode,owner_username,status,reporting_status,created_at
     FROM managed_sites
     WHERE client_id=$1 AND ($2::text IS NULL OR owner_username=$2)
     LIMIT 1`,
    [clientId, ownerFilter],
  );
  const row = siteResult.rows[0];
  if (!row) throw serviceError(404, 'SITE_NOT_FOUND', '站点不存在或不在你的管理范围内');

  const statsConfigured = ['active', 'awaiting_first_event'].includes(row.reporting_status);
  const site = {
    clientId: row.client_id,
    appOrigin: row.app_origin,
    mode: row.mode,
    ownerUsername: row.owner_username,
    status: row.status,
    reportingStatus: row.reporting_status,
    createdAt: row.created_at,
  };
  if (!statsConfigured) {
    return { site, members: null, totalMembers: null, totalLogins: null, latestActivityAt: null };
  }

  const safeLimit = Math.max(1, Math.min(200, Number.parseInt(limit, 10) || 100));
  const membersResult = await pool.query(
    `SELECT user_key,first_seen_at,last_seen_at,login_count,
            COUNT(*) OVER()::int AS total_count,
            COALESCE(SUM(login_count) OVER(),0)::bigint AS total_logins,
            MAX(last_seen_at) OVER() AS latest_activity_at
     FROM site_login_users
     WHERE client_id=$1
     ORDER BY last_seen_at DESC
     LIMIT $2`,
    [clientId, safeLimit],
  );
  return {
    site,
    members: membersResult.rows.map(member => ({
      memberId: siteMemberAlias(clientId, member.user_key),
      firstSeenAt: member.first_seen_at,
      lastSeenAt: member.last_seen_at,
      loginCount: Number(member.login_count || 0),
    })),
    totalMembers: Number(membersResult.rows[0]?.total_count || 0),
    totalLogins: Number(membersResult.rows[0]?.total_logins || 0),
    latestActivityAt: membersResult.rows[0]?.latest_activity_at || null,
  };
}

export async function recordSiteLoginEvent(pool, clientId, authorization, value) {
  if (!/^[a-z0-9][a-z0-9-]{1,50}$/.test(clientId)) {
    throw serviceError(404, 'SITE_NOT_FOUND', '站点不存在');
  }
  const token = String(authorization || '').replace(/^Bearer\s+/i, '');
  const siteResult = await pool.query(
    'SELECT client_id,report_token_hash,status FROM managed_sites WHERE client_id=$1',
    [clientId],
  );
  const site = siteResult.rows[0];
  if (!site || !site.report_token_hash || !claimMatches(site.report_token_hash, token)) {
    throw serviceError(401, 'REPORT_TOKEN_INVALID', '站点上报凭据无效');
  }
  if (site.status !== 'active') {
    throw serviceError(403, 'SITE_SUSPENDED', '站点统计已暂停');
  }
  const userKey = String(value?.userKey || '');
  if (!/^[A-Za-z0-9_-]{43}$/.test(userKey)) {
    throw serviceError(400, 'USER_KEY_INVALID', '匿名用户标识无效');
  }
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    await db.query(
      `INSERT INTO site_login_users (client_id,user_key)
       VALUES ($1,$2)
       ON CONFLICT (client_id,user_key) DO UPDATE
       SET last_seen_at=now(),login_count=site_login_users.login_count+1`,
      [clientId, userKey],
    );
    await db.query(
      "UPDATE managed_sites SET reporting_status='active',updated_at=now() WHERE client_id=$1",
      [clientId],
    );
    await db.query('COMMIT');
  } catch (error) {
    await db.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    db.release();
  }
}
