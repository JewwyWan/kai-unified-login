#!/usr/bin/env bash
set -euo pipefail

SERVICE_DIR=${SERVICE_DIR:-/data/paddi/kai-enrollment-service}
LOGIN_KIT_ROOT=${LOGIN_KIT_ROOT:-/data/paddi/kai-login-kit}
KEYCLOAK_CONTAINER=${KEYCLOAK_CONTAINER:-kai-identity-platform-keycloak-1}
OIDC_ENV=${OIDC_ENV:-/data/paddi/kai-native-oidc/kai-enroll/oidc.env}
IAT_COUNT=${IAT_COUNT:-100}
IAT_EXPIRATION=${IAT_EXPIRATION:-2592000}

die() {
  printf '错误：%s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "缺少命令：$1"
}

need docker
need openssl
need python3

[[ -d "$SERVICE_DIR" ]] || die "服务目录不存在：$SERVICE_DIR"
[[ -f "$OIDC_ENV" ]] || die "中央 OIDC 配置不存在：$OIDC_ENV"
docker inspect "$KEYCLOAK_CONTAINER" >/dev/null 2>&1 \
  || die "Keycloak 容器不存在：$KEYCLOAK_CONTAINER"
docker image inspect kai-login-gateway:1.3.6 >/dev/null 2>&1 \
  || docker build -t kai-login-gateway:1.3.6 "$LOGIN_KIT_ROOT"

cd "$SERVICE_DIR"
install -d -m 0755 downloads
  [[ -f downloads/kai-login-kit-v1.3.6.tar.gz ]] \
  || die "缺少 Login Kit 下载包"

if [[ ! -f secrets.env ]]; then
  temp_iat=$(mktemp)
  temp_env=$(mktemp)
  cleanup() {
    rm -f -- "$temp_iat" "$temp_env"
  }
  trap cleanup EXIT
  umask 077

  docker exec "$KEYCLOAK_CONTAINER" \
    /opt/keycloak/bin/kcadm.sh create clients-initial-access -r kai \
    -s "count=$IAT_COUNT" -s "expiration=$IAT_EXPIRATION" -o >"$temp_iat"

  initial_access_token=$(python3 - "$temp_iat" <<'PY'
import json,sys
with open(sys.argv[1], encoding="utf-8") as handle:
    value=json.load(handle).get("token")
if not isinstance(value, str) or len(value) < 32:
    raise SystemExit("Keycloak 未返回有效 Initial Access Token")
print(value)
PY
)
  oidc_client_secret=$(python3 - "$OIDC_ENV" <<'PY'
import sys
with open(sys.argv[1], encoding="utf-8") as handle:
    for raw in handle:
        if raw.startswith("OIDC_CLIENT_SECRET="):
            value=raw.rstrip("\n").split("=", 1)[1]
            if value:
                print(value)
                raise SystemExit(0)
raise SystemExit("中央 OIDC 配置缺少 Client Secret")
PY
)
  db_password=$(openssl rand -hex 32)
  session_secret=$(openssl rand -hex 32)
  master_key=$(openssl rand -base64 32)

  {
    printf 'POSTGRES_PASSWORD=%s\n' "$db_password"
    printf 'DB_PASSWORD=%s\n' "$db_password"
    printf 'AUTH_DB_PASSWORD=%s\n' "$db_password"
    printf 'AUTH_SESSION_SECRET=%s\n' "$session_secret"
    printf 'OIDC_CLIENT_SECRET=%s\n' "$oidc_client_secret"
    printf 'KEYCLOAK_INITIAL_ACCESS_TOKEN=%s\n' "$initial_access_token"
    printf 'ENROLLMENT_MASTER_KEY=%s\n' "$master_key"
  } >"$temp_env"
  install -m 0600 "$temp_env" secrets.env
  unset initial_access_token oidc_client_secret db_password session_secret master_key
fi

install -m 0600 gateway.env.example gateway.env
chmod 0600 secrets.env gateway.env
docker compose --env-file secrets.env -p kai-enrollment -f compose.yml config -q
docker compose --env-file secrets.env -p kai-enrollment -f compose.yml up -d --build
printf '中央异机接入服务已启动；敏感配置保存在 %s/secrets.env（0600）。\n' "$SERVICE_DIR"
