import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const source = new URL('../keycloak/import/kai-realm.json', import.meta.url);
const target = new URL('../build/realm/kai-realm.json', import.meta.url);
const required = [
  'TALENTSIFT_CLIENT_SECRET',
  'TALENTSIFT_ORIGIN',
  'KEYCLOAK_HOSTNAME',
  'SMTP_HOST',
  'SMTP_PORT',
  'SMTP_FROM',
  'SMTP_FROM_DISPLAY_NAME',
  'SMTP_USER',
  'SMTP_PASSWORD',
  'SMTP_STARTTLS',
  'SMTP_SSL'
];
for (const key of required) {
  if (!process.env[key]) throw new Error(`Missing ${key}`);
}

let text = await readFile(source, 'utf8');
for (const key of required.filter(key => key !== 'KEYCLOAK_HOSTNAME')) {
  const escaped = JSON.stringify(process.env[key]).slice(1, -1);
  text = text.replaceAll(`\${${key}}`, escaped);
}
text = text.replaceAll('id.kai.com', process.env.KEYCLOAK_HOSTNAME);
JSON.parse(text);
await mkdir(dirname(fileURLToPath(target)), { recursive: true });
await writeFile(target, text, { mode: 0o600 });
console.log(target.pathname);
