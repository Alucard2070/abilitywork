const express = require('express');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  secret: 'abilitywork-secret-key',
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false, maxAge: 24 * 60 * 60 * 1000 }
}));

// ─── In-memory database (replace with real DB later) ───────────────────────
const db = {
  users: [
    {
      id: 1,
      name: 'Asel Nurova',
      email: 'employee@test.com',
      passwordHash: bcrypt.hashSync('pass123', 10),
      role: 'employee',
      disability: 'Visual impairment',
      skills: ['JavaScript', 'UI/UX Design', 'Python'],
      bio: 'Frontend developer with 3 years experience.',
    },
    {
      id: 2,
      name: 'TechCorp KZ',
      email: 'employer@test.com',
      passwordHash: bcrypt.hashSync('pass123', 10),
      role: 'employer',
      company: 'TechCorp Kazakhstan',
      industry: 'Software Development',
      bio: 'We build inclusive digital products.',
    },
  ],
  jobs: [
    {
      id: 1,
      employerId: 2,
      title: 'Frontend Developer',
      company: 'TechCorp Kazakhstan',
      location: 'Almaty (Remote-friendly)',
      type: 'Full-time',
      salary: '300,000 – 500,000 KZT',
      accessibility: ['Remote work', 'Flexible hours', 'Screen-reader compatible tools'],
      description: 'We are looking for an inclusive-minded frontend developer to join our team.',
      tags: ['JavaScript', 'React', 'CSS'],
      postedAt: new Date().toISOString(),
    },
    {
      id: 2,
      employerId: 2,
      title: 'Data Analyst',
      company: 'TechCorp Kazakhstan',
      location: 'Nur-Sultan (Hybrid)',
      type: 'Part-time',
      salary: '200,000 – 350,000 KZT',
      accessibility: ['Wheelchair accessible office', 'Flexible hours', 'Sign language support'],
      description: 'Analyze datasets and produce reports. Assistive technology provided.',
      tags: ['Python', 'SQL', 'Excel'],
      postedAt: new Date().toISOString(),
    },
  ],
  nextUserId: 3,
  nextJobId: 3,
};

// ─── Auth middleware ────────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Not authenticated' });
  next();
}
function requireRole(role) {
  return (req, res, next) => {
    const user = db.users.find(u => u.id === req.session.userId);
    if (!user || user.role !== role) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}

// ─── Auth routes ────────────────────────────────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { name, email, password, role, company, disability } = req.body;
  if (!name || !email || !password || !role) return res.status(400).json({ error: 'Missing fields' });
  if (db.users.find(u => u.email === email)) return res.status(409).json({ error: 'Email already exists' });

  const passwordHash = await bcrypt.hash(password, 10);
  const user = { id: db.nextUserId++, name, email, passwordHash, role };
  if (role === 'employer') user.company = company || name;
  if (role === 'employee') user.disability = disability || '';
  db.users.push(user);

  req.session.userId = user.id;
  res.json({ success: true, user: sanitize(user) });
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const user = db.users.find(u => u.email === email);
  if (!user || !(await bcrypt.compare(password, user.passwordHash)))
    return res.status(401).json({ error: 'Invalid credentials' });

  req.session.userId = user.id;
  res.json({ success: true, user: sanitize(user) });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

app.get('/api/me', requireAuth, (req, res) => {
  const user = db.users.find(u => u.id === req.session.userId);
  res.json({ user: sanitize(user) });
});

// ─── Jobs routes ────────────────────────────────────────────────────────────
app.get('/api/jobs', (req, res) => {
  const { q, type, accessibility } = req.query;
  let jobs = db.jobs.map(j => ({
    ...j,
    employer: sanitize(db.users.find(u => u.id === j.employerId)),
  }));
  if (q) jobs = jobs.filter(j => j.title.toLowerCase().includes(q.toLowerCase()) ||
    j.description.toLowerCase().includes(q.toLowerCase()));
  if (type) jobs = jobs.filter(j => j.type === type);
  if (accessibility) jobs = jobs.filter(j => j.accessibility.some(a => a.toLowerCase().includes(accessibility.toLowerCase())));
  res.json({ jobs });
});

app.post('/api/jobs', requireAuth, requireRole('employer'), (req, res) => {
  const { title, location, type, salary, accessibility, description, tags } = req.body;
  const user = db.users.find(u => u.id === req.session.userId);
  const job = {
    id: db.nextJobId++,
    employerId: req.session.userId,
    title, location, type, salary,
    company: user.company || user.name,
    accessibility: accessibility || [],
    description, tags: tags || [],
    postedAt: new Date().toISOString(),
  };
  db.jobs.push(job);
  res.json({ success: true, job });
});

app.delete('/api/jobs/:id', requireAuth, requireRole('employer'), (req, res) => {
  const idx = db.jobs.findIndex(j => j.id === parseInt(req.params.id) && j.employerId === req.session.userId);
  if (idx === -1) return res.status(404).json({ error: 'Job not found' });
  db.jobs.splice(idx, 1);
  res.json({ success: true });
});

// ─── Helpers ────────────────────────────────────────────────────────────────
function sanitize(user) {
  if (!user) return null;
  const { passwordHash, ...safe } = user;
  return safe;
}

// ─── Serve frontend ─────────────────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`AbilityWork running on http://localhost:${PORT}`));
