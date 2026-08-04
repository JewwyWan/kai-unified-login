#!/bin/sh
set -eu

output_file=${KAI_CONNECTED_SITES_OUTPUT:-/data/paddi/kai-login-guide/connected-sites.json}
db_container=${KAI_ENROLLMENT_DB_CONTAINER:-kai-enrollment-db-1}

case "$output_file" in
  /data/paddi/kai-login-guide/*) ;;
  *)
    echo "refusing to write connected-sites data outside the guide root" >&2
    exit 1
    ;;
esac

output_dir=$(dirname "$output_file")
temp_file=$(mktemp "$output_dir/.connected-sites.XXXXXX")
cleanup() {
  rm -f -- "$temp_file"
}
trap cleanup EXIT HUP INT TERM

docker exec "$db_container" psql -X -qAt -U kai_enroll -d kai_enroll -c "
SELECT json_build_object(
  'version', 1,
  'generatedAt', to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
  'sites', COALESCE(
    json_agg(
      json_build_object('origin', app_origin)
      ORDER BY created_at, app_origin
    ),
    '[]'::json
  )
)::text
FROM managed_sites
WHERE status='active';
" > "$temp_file"

python3 -m json.tool "$temp_file" >/dev/null
chmod 0644 "$temp_file"
mv -f -- "$temp_file" "$output_file"
trap - EXIT HUP INT TERM
