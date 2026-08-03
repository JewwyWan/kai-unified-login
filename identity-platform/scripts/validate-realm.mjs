import { readFile } from 'node:fs/promises';

const path = process.argv[2] || new URL('../keycloak/import/kai-realm.json', import.meta.url);
const text = await readFile(path, 'utf8');
if (/\$\{[^}]+\}/.test(text)) throw new Error('Realm 文件仍包含未渲染占位符');
const realm = JSON.parse(text);
if (realm.realm !== 'kai') throw new Error('Realm 必须为 kai');
const client = realm.clients?.find(item => item.clientId === 'talentsift');
if (!client) throw new Error('缺少 talentsift client');
if (!client.standardFlowEnabled || client.implicitFlowEnabled || client.directAccessGrantsEnabled || client.serviceAccountsEnabled) throw new Error('TalentSift grant 配置不安全');
if (client.attributes?.['pkce.code.challenge.method'] !== 'S256') throw new Error('TalentSift 必须强制 PKCE S256');
if (client.redirectUris?.length !== 1 || !client.redirectUris[0].endsWith('/auth/callback')) throw new Error('TalentSift callback 必须精确配置');
if (client.attributes?.['post.logout.redirect.uris']?.includes('*')) throw new Error('退出回调不能使用通配符');
console.log('realm valid');
