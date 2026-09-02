const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

require('dotenv').config({ path: path.join(__dirname, '.env') });

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

const DATA_FILE = path.join(__dirname, 'data', 'users.json');
const DATA_BACKUP = path.join(__dirname, 'data', 'users.json.bak');
const adminSessions = new Set();
const userSessions = new Map(); // token -> userId
const writeQueue = Promise.resolve(); // serializes concurrent writes
let writeQueueTail = writeQueue; // last queued write (reassigned as writes queue up)

app.use(express.json());
app.use(express.static(__dirname));

// ---------- helpers ----------

function readFileSafe(file) {
  try {
    const raw = fs.readFileSync(file, 'utf8');
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) throw new Error('invalid format');
    return parsed;
  } catch (e) {
    return null;
  }
}

function readUsers() {
  const main = readFileSafe(DATA_FILE);
  if (main) return main;

  if (fs.existsSync(DATA_BACKUP)) {
    const backup = readFileSafe(DATA_BACKUP);
    if (backup) {
      console.warn('[data] MAIN CORRUPTED, restoring from backup');
      try {
        fs.writeFileSync(DATA_FILE, fs.readFileSync(DATA_BACKUP));
      } catch (e) {
        console.error('[data] failed to restore from backup:', e.message);
      }
      return backup;
    }
  }
  console.warn('[data] no valid data found, starting empty');
  return [];
}

function writeUsers(users) {
  if (!Array.isArray(users)) throw new Error('invalid users array');
  const dir = path.dirname(DATA_FILE);
  fs.mkdirSync(dir, { recursive: true });
  const payload = JSON.stringify(users, null, 2);
  try {
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, payload, 'utf8');
    fs.renameSync(tmp, DATA_FILE);
    fs.copyFileSync(DATA_FILE, DATA_BACKUP);
    console.log('[data] saved ' + users.length + ' users');
  } catch (e) {
    console.error('[data] write failed:', e.message);
    throw e;
  }
}

// serialize writes so concurrent requests cannot overwrite each other
function enqueueWrite(fn) {
  const run = writeQueueTail.then(fn, fn);
  writeQueueTail = run.catch(() => {});
  return run;
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function hashPassword(password, salt) {
  const key = crypto.scryptSync(String(password), salt, 64);
  return key.toString('hex');
}

function verifyPassword(password, stored) {
  const parts = String(stored).split(':');
  const hash = parts[0];
  const salt = parts.slice(1).join(':');
  if (!salt || !hash) return false;
  const candidate = hashPassword(password, salt);
  return safeEqual(candidate, hash);
}

function sanitizeUser(user) {
  const { pw, password, device, ...rest } = user;
  return { ...rest };
}

function requireAdmin(req, res, next) {
  const token = req.query.token || (req.body && req.body.token);
  if (token && adminSessions.has(token)) return next();
  res.status(401).json({ success: false, message: 'غير مصرح به' });
}

// ---------- pages ----------

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
app.get('/admin-login', (req, res) => res.sendFile(path.join(__dirname, 'admin-login.html')));

// ---------- admin auth ----------

app.post('/api/admin-login', (req, res) => {
  if (!ADMIN_PASSWORD) {
    return res.status(500).json({ success: false, message: 'ADMIN_PASSWORD غير مضبوط في متغير البيئة' });
  }
  const { password } = req.body || {};
  if (typeof password === 'string' && safeEqual(password, ADMIN_PASSWORD)) {
    const token = crypto.randomBytes(32).toString('hex');
    adminSessions.add(token);
    return res.json({ success: true, token });
  }
  return res.status(401).json({ success: false, message: 'كلمة المرور غير صحيحة' });
});

app.get('/api/admin-verify', (req, res) => {
  const token = req.query.token;
  if (token && adminSessions.has(token)) return res.json({ success: true });
  return res.status(401).json({ success: false });
});

app.post('/api/admin-logout', (req, res) => {
  const { token } = req.body || {};
  if (token) adminSessions.delete(token);
  res.json({ success: true });
});

// ---------- subscribers ----------

app.post('/api/subscribe', (req, res) => {
  const { name, email, password, phone } = req.body || {};
  const emailNorm = String(email || '').trim().toLowerCase();
  const phoneNorm = String(phone || '').trim();

  if (!name || !String(name).trim()) return res.status(400).json({ success: false, message: 'الاسم مطلوب' });
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(emailNorm)) return res.status(400).json({ success: false, message: 'بريد إلكتروني غير صالح' });
  if (typeof password !== 'string' || password.length < 6) return res.status(400).json({ success: false, message: 'كلمة المرور يجب أن تكون 6 أحرف على الأقل' });
  if (!phoneNorm) return res.status(400).json({ success: false, message: 'رقم الهاتف مطلوب' });

  const salt = crypto.randomBytes(16).toString('hex');
  const user = {
    id: Date.now(),
    name: String(name).trim(),
    email: emailNorm,
    phone: phoneNorm,
    active: false,
    pw: hashPassword(password, salt) + ':' + salt,
    registeredAt: new Date().toISOString(),
    device: String((req.body && req.body.device) || '').slice(0, 200)
  };

  enqueueWrite(() => {
    const users = readUsers();
    if (users.some(u => u.email === emailNorm)) {
      throw new Error('EMAIL_EXISTS');
    }
    users.push(user);
    writeUsers(users);
    return users;
  }).then(() => {
    res.json({ success: true, message: 'تم التسجيل بنجاح! في انتظار التفعيل' });
  }).catch((e) => {
    if (e && e.message === 'EMAIL_EXISTS') {
      res.status(409).json({ success: false, message: 'هذا البريد الإلكتروني مسجل بالفعل' });
    } else {
      res.status(500).json({ success: false, message: 'حدث خطأ في حفظ البيانات، حاول لاحقاً' });
    }
  });
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body || {};
  const emailNorm = String(email || '').trim().toLowerCase();
  const user = readUsers().find(u => u.email === emailNorm);

  if (!user || !verifyPassword(password, user.pw)) {
    return res.status(401).json({ success: false, message: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' });
  }
  if (!user.active) {
    return res.status(403).json({ success: false, message: 'حسابك في انتظار التفعيل من المسؤول' });
  }

  const token = crypto.randomBytes(32).toString('hex');
  userSessions.set(token, user.id);
  res.json({ success: true, token, user: sanitizeUser(user) });
});

app.get('/api/verify', (req, res) => {
  const token = req.query.token;
  if (token && userSessions.has(token)) {
    const id = userSessions.get(token);
    const user = readUsers().find(u => u.id === id);
    if (user && user.active) return res.json({ success: true });
  }
  return res.status(401).json({ success: false });
});

app.post('/api/logout', (req, res) => {
  const { token } = req.body || {};
  if (token) userSessions.delete(token);
  res.json({ success: true });
});

// ---------- admin API (protected) ----------

app.use('/api/admin/users', requireAdmin);

app.get('/api/admin/users', (req, res) => {
  const users = readUsers();
  res.json({
    total: users.length,
    active: users.filter(u => u.active).length,
    pending: users.filter(u => !u.active).length,
    users: users.map(sanitizeUser)
  });
});

app.post('/api/admin/users/:id/toggle', (req, res) => {
  const id = Number(req.params.id);
  const activate = !!req.body.activate;
  enqueueWrite(() => {
    const users = readUsers();
    const user = users.find(u => u.id === id);
    if (!user) throw new Error('NOT_FOUND');
    user.active = activate;
    writeUsers(users);
    return sanitizeUser(user);
  }).then((sanitized) => {
    res.json({ success: true, user: sanitized });
  }).catch((e) => {
    if (e && e.message === 'NOT_FOUND') {
      res.status(404).json({ success: false, message: 'المستخدم غير موجود' });
    } else {
      res.status(500).json({ success: false, message: 'حدث خطأ في حفظ البيانات' });
    }
  });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`BEM Helper server is running on http://localhost:${PORT}`);
  });
}

module.exports = { app, readUsers, writeUsers, hashPassword, verifyPassword, adminSessions, userSessions };
