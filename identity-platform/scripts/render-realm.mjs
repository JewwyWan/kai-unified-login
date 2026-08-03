import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const source = new URL('../keycloak/import/kai-realm.json', import.meta.url);
const target = new URL('../build/realm/kai-realm.json', import.meta.url);
const required = ['TALENTSIFT_CLIENT_SECRET', 'TALENTSIFT_ORIGIN', 'KEYCLOAK_HOSTNAME'];
for (const key of required) {
  if (!process.env[key]) throw new Error(`Missing ${key}`);
}

let text = await readFile(source, 'utf8');
text = text
  .replaceAll('${TALENTSIFT_CLIENT_SECRET}', process.env.TALENTSIFT_CLIENT_SECRET)
  .replaceAll('${TALENTSIFT_ORIGIN}', process.env.TALENTSIFT_ORIGIN)
  .replaceAll('id.kai.com', process.env.KEYCLOAK_HOSTNAME);
JSON.parse(text);
await mkdir(dirname(fileURLToPath(target)), { recursive: true });
await writeFile(target, text, { mode: 0o600 });
console.log(target.pathname);
