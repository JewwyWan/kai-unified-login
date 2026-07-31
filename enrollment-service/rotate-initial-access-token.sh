#!/usr/bin/env bash
set -euo pipefail
umask 077

SERVICE_DIR=${SERVICE_DIR:-/data/paddi/kai-enrollment-service}
KEYCLOAK_CONTAINER=${KEYCLOAK_CONTAINER:-kai-identity-platform-keycloak-1}
IAT_COUNT=${IAT_COUNT:-100}
IAT_EXPIRATION=${IAT_EXPIRATION:-2592000}

cd "$SERVICE_DIR"
[[ -f secrets.env ]] || {
  printf '错误：找不到 %s/secrets.env\n' "$SERVICE_DIR" >&2
  exit 1
}

temp_iat=$(mktemp)
temp_env=$(mktemp)
cleanup() {
  rm -f -- "$temp_iat" "$temp_env"
}
trap cleanup EXIT

docker exec "$KEYCLOAK_CONTAINER" \
  /opt/keycloak/bin/kcadm.sh create clients-initial-access -r kai \
  -s "count=$IAT_COUNT" -s "expiration=$IAT_EXPIRATION" -o >"$temp_iat"

python3 - "$temp_iat" secrets.env >"$temp_env" <<'PY'
import json,sys
iat_path, env_path = sys.argv[1:]
with open(iat_path, encoding="utf-8") as handle:
    token=json.load(handle).get("token")
if not isinstance(token, str) or len(token) < 32:
    raise SystemExit("Keycloak 未返回有效 Initial Access Token")
found=False
with open(env_path, encoding="utf-8") as handle:
    for raw in handle:
        if raw.startswith("KEYCLOAK_INITIAL_ACCESS_TOKEN="):
            print(f"KEYCLOAK_INITIAL_ACCESS_TOKEN={token}")
            found=True
        else:
            print(raw, end="")
if not found:
    print(f"KEYCLOAK_INITIAL_ACCESS_TOKEN={token}")
PY

install -m 0600 "$temp_env" secrets.env
docker compose --env-file secrets.env -p kai-enrollment -f compose.yml \
  up -d --no-deps --force-recreate broker
printf 'Initial Access Token 已轮换，并已重新启动中央接入代理；未输出 Token。\n'
