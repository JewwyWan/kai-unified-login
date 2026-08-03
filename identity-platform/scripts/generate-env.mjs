import { randomBytes } from 'node:crypto';
import { writeFile } from 'node:fs/promises';

const output = process.argv[2] || '.env';
const keycloakHostname = process.env.KEYCLOAK_HOSTNAME || 'id.kai.com';
const talentsiftOrigin = process.env.TALENTSIFT_ORIGIN || 'https://talentsift.kai.com';
const secret = () => randomBytes(32).toString('base64url');
const text = `KEYCLOAK_VERSION=26.3.1
POSTGRES_VERSION=16.9-alpine
KEYCLOAK_HOSTNAME=${keycloakHostname}
KEYCLOAK_HTTP_PORT=8180
KC_DB_NAME=keycloak
KC_DB_USER=keycloak
KC_DB_PASSWORD=${secret()}
KC_BOOTSTRAP_ADMIN_USERNAME=kai-bootstrap-admin
KC_BOOTSTRAP_ADMIN_PASSWORD=${secret()}
TALENTSIFT_ORIGIN=${talentsiftOrigin}
TALENTSIFT_CLIENT_SECRET=${secret()}
`;
await writeFile(output, text, { flag: 'wx', mode: 0o600 });
console.log(output);
