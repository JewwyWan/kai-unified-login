import { readFile, writeFile } from 'node:fs/promises';

const replacements = [
  {
    name: 'account login label and chat return path',
    before: '<a class="btn btn-accent landing-only" id="login-btn" href="/auth/login">使用 KAI Passkey 登录</a>',
    after: '<a class="btn btn-accent landing-only" id="login-btn" href="/auth/login?return_to=%2F%3Fview%3Dchat">登录 KAI 账号</a>',
  },
  {
    name: 'authenticated chat return path',
    before: `async function requireCurrentUser() {
  if (currentUser || await loadCurrentUser()) return true;
  location.assign('/auth/login');
  return false;
}`,
    after: `async function requireCurrentUser(returnTo = '/?view=chat') {
  if (currentUser || await loadCurrentUser()) return true;
  location.assign(\`/auth/login?return_to=\${encodeURIComponent(returnTo)}\`);
  return false;
}`,
  },
  {
    name: 'resume the requested chat after authentication',
    before: `async function switchToChat(promptText = '') {
  if (!(await requireCurrentUser())) return;
  document.body.classList.remove('mode-landing');
  document.body.classList.add('mode-chat');
  showWelcome();
  if (promptText) {
    messageInput.value = promptText;
    messageInput.dispatchEvent(new Event('input'));
  }
  requestAnimationFrame(() => messageInput.focus());
}`,
    after: `async function switchToChat(promptText = '') {
  if (promptText && !currentUser) sessionStorage.setItem('talentsift_pending_prompt', promptText);
  if (!(await requireCurrentUser('/?view=chat'))) return;
  const restoredPrompt = promptText || sessionStorage.getItem('talentsift_pending_prompt') || '';
  sessionStorage.removeItem('talentsift_pending_prompt');
  if (new URLSearchParams(location.search).get('view') === 'chat') history.replaceState({}, '', '/');
  document.body.classList.remove('mode-landing');
  document.body.classList.add('mode-chat');
  showWelcome();
  if (restoredPrompt) {
    messageInput.value = restoredPrompt;
    messageInput.dispatchEvent(new Event('input'));
  }
  requestAnimationFrame(() => messageInput.focus());
}`,
  },
  {
    name: 'chat-mode bootstrap',
    before: `document.body.classList.add('mode-landing');
loadCurrentUser().catch(() => {});`,
    after: `document.body.classList.add('mode-landing');
(async () => {
  await loadCurrentUser().catch(() => false);
  if (new URLSearchParams(location.search).get('view') === 'chat') await switchToChat();
})();`,
  },
];

export function patchTalentSiftHtml(source) {
  let output = source;
  for (const replacement of replacements) {
    if (output.includes(replacement.after)) continue;
    if (!output.includes(replacement.before)) {
      throw new Error(`TalentSift patch precondition failed: ${replacement.name}`);
    }
    output = output.replace(replacement.before, replacement.after);
  }
  return output;
}

async function main() {
  const targets = process.argv.slice(2);
  if (!targets.length) throw new Error('Usage: node patch-auth-trigger.mjs <index.html> [...]');
  for (const target of targets) {
    const source = await readFile(target, 'utf8');
    const output = patchTalentSiftHtml(source);
    if (output !== source) await writeFile(target, output, 'utf8');
    process.stdout.write(`${target}: ${output === source ? 'already patched' : 'patched'}\n`);
  }
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1].replaceAll('\\\\', '/')}`).href) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
