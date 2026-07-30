import pg from 'pg';

const { Pool } = pg;

export class PostgresAuthStore {
  constructor({ databaseUrl, databaseHost, databasePort, databaseName, databaseUser, databasePassword, sessionSecret }) {
    if (!sessionSecret) throw new Error('AUTH_SESSION_SECRET 未配置');
    const connection = databaseUrl
      ? { connectionString: databaseUrl }
      : {
          host: databaseHost,
          port: Number(databasePort),
          database: databaseName,
          user: databaseUser,
          password: databasePassword,
        };
    this.pool = new Pool({ ...connection, max: 8, idleTimeoutMillis: 30_000 });
    this.sessionSecret = sessionSecret;
  }

  async init() {
    await this.pool.query(`
      CREATE EXTENSION IF NOT EXISTS pgcrypto;
      CREATE TABLE IF NOT EXISTS oidc_transactions (
        state_hash text PRIMARY KEY,
        payload bytea NOT NULL,
        expires_at timestamptz NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE INDEX IF NOT EXISTS oidc_transactions_expires_idx ON oidc_transactions (expires_at);

      CREATE TABLE IF NOT EXISTS app_sessions (
        token_hash text PRIMARY KEY,
        issuer text NOT NULL,
        subject text NOT NULL,
        oidc_sid text,
        profile jsonb NOT NULL,
        roles jsonb NOT NULL,
        id_token bytea,
        created_at timestamptz NOT NULL DEFAULT now(),
        last_seen_at timestamptz NOT NULL DEFAULT now(),
        idle_expires_at timestamptz NOT NULL,
        absolute_expires_at timestamptz NOT NULL
      );
      CREATE INDEX IF NOT EXISTS app_sessions_principal_idx ON app_sessions (issuer, subject);
      CREATE INDEX IF NOT EXISTS app_sessions_sid_idx ON app_sessions (issuer, oidc_sid) WHERE oidc_sid IS NOT NULL;
      CREATE INDEX IF NOT EXISTS app_sessions_expiry_idx ON app_sessions (idle_expires_at, absolute_expires_at);

      CREATE TABLE IF NOT EXISTS used_logout_tokens (
        jti_hash text PRIMARY KEY,
        expires_at timestamptz NOT NULL
      );
      CREATE INDEX IF NOT EXISTS used_logout_tokens_expires_idx ON used_logout_tokens (expires_at);
    `);
    return this;
  }

  async putTransaction(stateHash, payload, expiresAt) {
    await this.pool.query(
      `INSERT INTO oidc_transactions (state_hash, payload, expires_at)
       VALUES ($1, pgp_sym_encrypt($2, $3), $4)
       ON CONFLICT (state_hash) DO NOTHING`,
      [stateHash, JSON.stringify(payload), this.sessionSecret, new Date(expiresAt)],
    );
  }

  async consumeTransaction(stateHash) {
    const result = await this.pool.query(
      `DELETE FROM oidc_transactions
       WHERE state_hash = $1 AND expires_at > now()
       RETURNING pgp_sym_decrypt(payload, $2) AS payload`,
      [stateHash, this.sessionSecret],
    );
    if (!result.rowCount) return null;
    return JSON.parse(result.rows[0].payload);
  }

  async createSession({ tokenHash, owner, sid, profile, roles, idToken, idleExpiresAt, absoluteExpiresAt }) {
    await this.pool.query(
      `INSERT INTO app_sessions
       (token_hash, issuer, subject, oidc_sid, profile, roles, id_token, idle_expires_at, absolute_expires_at)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, pgp_sym_encrypt($7, $8), $9, $10)`,
      [
        tokenHash,
        owner.iss,
        owner.sub,
        sid,
        JSON.stringify(profile),
        JSON.stringify(roles),
        idToken || '',
        this.sessionSecret,
        new Date(idleExpiresAt),
        new Date(absoluteExpiresAt),
      ],
    );
  }

  async getSession(tokenHash, idleTtlMs) {
    const result = await this.pool.query(
      `SELECT token_hash, issuer, subject, oidc_sid, profile, roles,
              pgp_sym_decrypt(id_token, $2) AS id_token,
              created_at, last_seen_at, idle_expires_at, absolute_expires_at
       FROM app_sessions
       WHERE token_hash = $1 AND idle_expires_at > now() AND absolute_expires_at > now()`,
      [tokenHash, this.sessionSecret],
    );
    if (!result.rowCount) return null;
    const row = result.rows[0];
    const now = Date.now();
    const absolute = new Date(row.absolute_expires_at).getTime();
    if (now - new Date(row.last_seen_at).getTime() >= 5 * 60 * 1000) {
      const nextIdle = new Date(Math.min(now + idleTtlMs, absolute));
      await this.pool.query(
        `UPDATE app_sessions SET last_seen_at = now(), idle_expires_at = $2
         WHERE token_hash = $1 AND idle_expires_at > now() AND absolute_expires_at > now()`,
        [tokenHash, nextIdle],
      );
      row.idle_expires_at = nextIdle;
    }
    return row;
  }

  async deleteSession(tokenHash) {
    const result = await this.pool.query(
      `DELETE FROM app_sessions WHERE token_hash = $1
       RETURNING pgp_sym_decrypt(id_token, $2) AS id_token`,
      [tokenHash, this.sessionSecret],
    );
    return result.rows[0]?.id_token || null;
  }

  async deleteBySid(issuer, sid) {
    const result = await this.pool.query(
      'DELETE FROM app_sessions WHERE issuer = $1 AND oidc_sid = $2',
      [issuer, sid],
    );
    return result.rowCount;
  }

  async deleteBySubject(issuer, subject) {
    const result = await this.pool.query(
      'DELETE FROM app_sessions WHERE issuer = $1 AND subject = $2',
      [issuer, subject],
    );
    return result.rowCount;
  }

  async consumeLogoutJti(jtiHash, expiresAt) {
    const result = await this.pool.query(
      `INSERT INTO used_logout_tokens (jti_hash, expires_at)
       VALUES ($1, $2)
       ON CONFLICT (jti_hash) DO NOTHING
       RETURNING jti_hash`,
      [jtiHash, new Date(expiresAt)],
    );
    return result.rowCount === 1;
  }

  async cleanup() {
    await this.pool.query('DELETE FROM oidc_transactions WHERE expires_at <= now()');
    await this.pool.query('DELETE FROM app_sessions WHERE idle_expires_at <= now() OR absolute_expires_at <= now()');
    await this.pool.query('DELETE FROM used_logout_tokens WHERE expires_at <= now()');
  }

  async close() {
    await this.pool.end();
  }
}
