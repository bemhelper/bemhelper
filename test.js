const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const http = require('http');

const PORT = 3999;
const DATA_FILE = path.join(__dirname, 'data', 'users.json');
const BASE = `http://localhost:${PORT}`;

let passed = 0;
let failed = 0;

function ok(cond, name) {
  if (cond) { passed++; console.log('  PASS  ' + name); }
  else { failed++; console.log('  FAIL  ' + name); }
}

function req(method, url, body, token) {
  return new Promise((resolve) => {
    const data = body ? JSON.stringify(body) : null;
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers.token = token;
    const r = http.request(BASE + url, {
      method,
      headers
    }, (res) => {
      let raw = '';
      res.on('data', c => raw += c);
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(raw); } catch (e) {}
        resolve({ status: res.statusCode, json });
      });
    });
    r.on('error', e => resolve({ status: 0, json: null, error: e.message }));
    if (data) r.write(data);
    r.end();
  });
}

async function run() {
  // clean data file before tests
  try { fs.unlinkSync(DATA_FILE); } catch (e) {}

  console.log('\n== 1. Subscription ==');
  const sub = await req('POST', '/api/subscribe', { name: 'أحمد', email: 'A@test.com', password: 'secret1', phone: '055', device: 'test' });
  ok(sub.status === 200 && sub.json.success, 'subscribe creates user');
  const dupe = await req('POST', '/api/subscribe', { name: 'x', email: 'a@test.com', password: 'secret1', phone: '055' });
  ok(dupe.status === 409, 'duplicate email rejected');
  const badEmail = await req('POST', '/api/subscribe', { name: 'x', email: 'bad', password: 'secret1', phone: '055' });
  ok(badEmail.status === 400, 'invalid email rejected');
  const shortPw = await req('POST', '/api/subscribe', { name: 'x', email: 'b@test.com', password: '123', phone: '055' });
  ok(shortPw.status === 400, 'short password rejected');

  console.log('\n== 2. Password hashing ==');
  const stored = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))[0];
  const noPlain = !String(stored.pw).includes('secret1');
  ok(noPlain, 'password is not stored in plain text');
  ok(stored.pw.includes(':'), 'password stored as salt:hash');

  console.log('\n== 3. Login ==');
  const loginPending = await req('POST', '/api/login', { email: 'a@test.com', password: 'secret1' });
  ok(loginPending.status === 403, 'inactive user cannot login (403)');
  const loginWrong = await req('POST', '/api/login', { email: 'a@test.com', password: 'wrong' });
  ok(loginWrong.status === 401, 'wrong password rejected (401)');

  // admin login
  const admin = await req('POST', '/api/admin-login', { password: 'testadminpw' });
  ok(admin.status === 200 && admin.json.success, 'admin login succeeds');
  const adminToken = admin.json.token;

  console.log('\n== 4. Admin protected API ==');
  const noAuth = await req('GET', '/api/admin/users');
  ok(noAuth.status === 401, 'admin users endpoint requires auth');
  const users = await req('GET', '/api/admin/users?token=' + adminToken);
  ok(users.status === 200 && users.json.total === 1, 'admin sees real subscribers');
  ok(users.json.users[0].pw === undefined, 'admin response hides password hash');

  const toggle = await req('POST', `/api/admin/users/${users.json.users[0].id}/toggle?token=` + adminToken, { activate: true });
  ok(toggle.status === 200 && toggle.json.success, 'admin can activate user');

  console.log('\n== 5. Login after activation ==');
  const loginOk = await req('POST', '/api/login', { email: 'a@test.com', password: 'secret1' });
  ok(loginOk.status === 200 && loginOk.json.success && loginOk.json.token, 'active user can login');
  ok(loginOk.json.user.pw === undefined, 'login response hides password hash');
  const userToken = loginOk.json.token;
  const verify = await req('GET', '/api/verify?token=' + userToken);
  ok(verify.status === 200 && verify.json.success, 'user token verifies');

  console.log('\n== 6. Admin cannot access user gate / separation ==');
  const adminOnUserGate = await req('GET', '/api/verify?token=' + adminToken);
  ok(adminOnUserGate.status === 401, 'admin token does not pass user verify');
  const userOnAdminGate = await req('GET', '/api/admin/users?token=' + userToken);
  ok(userOnAdminGate.status === 401, 'user token does not pass admin gate');

  console.log('\n== 7. Logout ==');
  const logout = await req('POST', '/api/logout', { token: userToken });
  ok(logout.status === 200, 'logout succeeds');
  const verifyAfter = await req('GET', '/api/verify?token=' + userToken);
  ok(verifyAfter.status === 401, 'token invalid after logout');

  console.log('\n== 8. Concurrent writes (no lost update) ==');
  const payloads = Array.from({ length: 50 }, (_, i) => ({
    name: 'U' + i,
    email: 'user' + i + '@test.com',
    password: 'secret1',
    phone: '0' + i
  }));
  const results = await Promise.all(payloads.map(p => req('POST', '/api/subscribe', p)));
  const created = results.filter(r => r.status === 200).length;
  ok(created === 50, 'all 50 concurrent subscriptions succeed (' + created + '/50)');
  const afterConcurrent = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  ok(afterConcurrent.length === 51, 'no user lost after concurrent writes (' + afterConcurrent.length + ' total)');

  console.log('\n== 9. Backup + restore ==');
  const bf = fs.readFileSync(DATA_FILE, 'utf8');
  fs.writeFileSync(DATA_FILE, '{corrupted!!');
  const list = await req('GET', '/api/admin/users?token=' + adminToken);
  ok(list.status === 200 && list.json.total === 51, 'server serves from backup after main corrupt');
  const restored = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  ok(restored.length === 51 && restored[0].email, 'main file restored from backup');
  ok(fs.existsSync(path.join(__dirname, 'data', 'users.json.bak')), 'backup file exists');

  console.log(`\n==== RESULT: ${passed} passed, ${failed} failed ====\n`);
  process.exit(failed ? 1 : 0);
}

const child = spawn('node', ['server.js'], {
  env: { ...process.env, PORT: String(PORT), ADMIN_PASSWORD: 'testadminpw' }
});

let started = false;
child.stdout.on('data', d => { process.stdout.write(d); if (!started && String(d).includes('running')) { started = true; run(); } });
child.stderr.on('data', d => process.stdout.write(d));

setTimeout(() => { if (!started) { console.log('Server failed to start'); process.exit(1); } }, 10000);
