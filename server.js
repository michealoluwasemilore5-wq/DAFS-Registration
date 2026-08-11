const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'Destiny';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'Destiny_123';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'registrations.json');
const sessions = new Map();

fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DATA_FILE)) fs.writeFileSync(DATA_FILE, '[]');

app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

function clean(value) {
  return String(value ?? '').trim();
}

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function createSession(username) {
  const raw = `${username}:${Date.now()}:${crypto.randomBytes(24).toString('hex')}`;
  const token = crypto.createHmac('sha256', SESSION_SECRET).update(raw).digest('hex');
  sessions.set(token, { username, expiresAt: Date.now() + 8 * 60 * 60 * 1000 });
  return token;
}

function getSession(req) {
  const header = req.headers.cookie || '';
  const match = header.match(/(?:^|; )dafs_admin_session=([^;]+)/);
  if (!match) return null;
  const session = sessions.get(match[1]);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    sessions.delete(match[1]);
    return null;
  }
  return { token: match[1], ...session };
}

function requireAdmin(req, res, next) {
  const session = getSession(req);
  if (!session) return res.status(401).json({ message: 'Admin login required.' });
  req.admin = session;
  next();
}

app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.post('/api/admin/login', (req, res) => {
  const username = clean(req.body.username);
  const password = clean(req.body.password);

  if (!safeEqual(username, ADMIN_USERNAME) || !safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).json({ message: 'Incorrect username or password.' });
  }

  const token = createSession(username);
  res.setHeader('Set-Cookie', `dafs_admin_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800`);
  res.json({ message: 'Login successful.' });
});

app.post('/api/admin/logout', (req, res) => {
  const session = getSession(req);
  if (session) sessions.delete(session.token);
  res.setHeader('Set-Cookie', 'dafs_admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
  res.json({ message: 'Logged out.' });
});

app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ username: req.admin.username });
});

app.post('/api/register', (req, res) => {
  const required = ['firstName','lastName','dateOfBirth','gender','classApplying','guardianName','phone','relationship','address'];
  const missing = required.filter(key => !clean(req.body[key]));
  if (missing.length) {
    return res.status(400).json({ message: 'Please complete all required fields.' });
  }

  const registrations = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  const applicationId = 'DAFS-' + Date.now().toString().slice(-8);

  const record = {
    applicationId,
    firstName: clean(req.body.firstName),
    lastName: clean(req.body.lastName),
    otherName: clean(req.body.otherName),
    dateOfBirth: clean(req.body.dateOfBirth),
    gender: clean(req.body.gender),
    classApplying: clean(req.body.classApplying),
    guardianName: clean(req.body.guardianName),
    phone: clean(req.body.phone),
    email: clean(req.body.email),
    relationship: clean(req.body.relationship),
    address: clean(req.body.address),
    previousSchool: clean(req.body.previousSchool),
    previousClass: clean(req.body.previousClass),
    additionalInfo: clean(req.body.additionalInfo),
    submittedAt: new Date().toISOString()
  };

  registrations.push(record);
  fs.writeFileSync(DATA_FILE, JSON.stringify(registrations, null, 2));
  res.status(201).json({ message: 'Registration submitted.', applicationId });
});

app.get('/api/registrations', requireAdmin, (req, res) => {
  const registrations = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  res.json(registrations);
});

app.listen(PORT, () => {
  console.log(`DAFS registration website running at http://localhost:${PORT}`);
  console.log(`Admin dashboard: http://localhost:${PORT}/admin`);
  console.log(`Admin username: ${ADMIN_USERNAME}`);
  console.log('Change ADMIN_PASSWORD before putting the site online.');
});
