import assert from 'node:assert/strict';
import test from 'node:test';
import { patchTalentSiftHtml } from './patch-auth-trigger.mjs';

const fixture = `<a class="btn btn-accent landing-only" id="login-btn" href="/auth/login">使用 KAI Passkey 登录</a>
async function requireCurrentUser() {
  if (currentUser || await loadCurrentUser()) return true;
  location.assign('/auth/login');
  return false;
}
async function switchToChat(promptText = '') {
  if (!(await requireCurrentUser())) return;
  document.body.classList.remove('mode-landing');
  document.body.classList.add('mode-chat');
  showWelcome();
  if (promptText) {
    messageInput.value = promptText;
    messageInput.dispatchEvent(new Event('input'));
  }
  requestAnimationFrame(() => messageInput.focus());
}
document.body.classList.add('mode-landing');
loadCurrentUser().catch(() => {});`;

test('TalentSift only asks for a KAI account when chat is requested', () => {
  const output = patchTalentSiftHtml(fixture);
  assert.match(output, />登录 KAI 账号<\/a>/);
  assert.match(output, /return_to=%2F%3Fview%3Dchat/);
  assert.match(output, /talentsift_pending_prompt/);
  assert.match(output, /get\('view'\) === 'chat'/);
  assert.doesNotMatch(output, /使用 KAI Passkey 登录/);
});

test('TalentSift patch is idempotent', () => {
  const once = patchTalentSiftHtml(fixture);
  assert.equal(patchTalentSiftHtml(once), once);
});
