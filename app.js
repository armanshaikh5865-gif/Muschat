const $ = id => document.getElementById(id);
let mode = 'login';
function showMessage(id, text, error = false) { $(id).textContent = text; $(id).classList.toggle('error', error); }
async function api(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) }
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || 'Something went wrong.');
  return data;
}
function setMode(next) {
  mode = next;
  const registering = mode === 'register';
  $('loginTab').classList.toggle('active', !registering);
  $('registerTab').classList.toggle('active', registering);
  $('formTitle').textContent = registering ? 'Create your account' : 'Welcome back';
  $('formSubtitle').textContent = registering ? 'Join Muschat with your email and a password.' : 'Sign in to continue to your conversations.';
  $('submitButton').textContent = registering ? 'Create account' : 'Log in';
  $('password').autocomplete = registering ? 'new-password' : 'current-password';
  $('passwordHint').classList.toggle('hidden', !registering);
  $('password').minLength = registering ? 8 : 1;
  showMessage('formMessage', '');
}
$('loginTab').addEventListener('click', () => setMode('login'));
$('registerTab').addEventListener('click', () => setMode('register'));
$('authForm').addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('submitButton');
  const email = $('email').value.trim();
  const password = $('password').value;
  if (mode === 'register' && (password.length < 8 || password.length > 72)) {
    showMessage('formMessage', 'Password must be 8–72 characters long.', true); return;
  }
  button.disabled = true;
  button.textContent = mode === 'register' ? 'Creating account…' : 'Signing in…';
  try {
    const endpoint = mode === 'register' ? '/api/auth/register' : '/api/auth/login';
    await api(endpoint, { method: 'POST', body: JSON.stringify({ email, password }) });
    await loadAccount();
  } catch (error) {
    showMessage('formMessage', error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = mode === 'register' ? 'Create account' : 'Log in';
  }
});
async function loadAccount() {
  const { user } = await api('/api/me');
  $('authView').classList.add('hidden');
  $('accountView').classList.remove('hidden');
  $('displayNameHeading').textContent = user.displayName ? `, ${user.displayName}` : '';
  $('displayName').value = user.displayName || '';
  $('username').value = user.username || '';
}
$('profileForm').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  try {
    const result = await api('/api/profile', { method: 'PATCH', body: JSON.stringify({ displayName: $('displayName').value.trim(), username: $('username').value.trim() }) });
    $('displayNameHeading').textContent = result.user.displayName ? `, ${result.user.displayName}` : '';
    showMessage('profileMessage', 'Profile saved successfully.');
  } catch (error) { showMessage('profileMessage', error.message, true); }
  finally { button.disabled = false; }
});
$('logoutButton').addEventListener('click', async () => {
  try { await api('/api/auth/logout', { method: 'POST' }); }
  finally { $('accountView').classList.add('hidden'); $('authView').classList.remove('hidden'); $('authForm').reset(); setMode('login'); }
});
(async () => { try { await loadAccount(); } catch { $('authView').classList.remove('hidden'); } })();
