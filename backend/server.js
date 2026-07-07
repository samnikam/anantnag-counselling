const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const express = require('express');
const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const session = require('express-session');
const FileStore = require('session-file-store')(session);
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const helmet = require('helmet');
const crypto = require('crypto');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const DB_PATH = path.join(__dirname, 'portal.db');
const FRONTEND_DIR = path.join(__dirname, '..');

// Session secret — persisted to backend/.env so it stays stable across restarts
// (sessions would otherwise invalidate on every deploy) without ever being hardcoded/committed.
const ENV_PATH = path.join(__dirname, '.env');
let SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET) {
  if (IS_PROD) throw new Error('SESSION_SECRET must be set via environment variable in production');
  SESSION_SECRET = crypto.randomBytes(32).toString('hex');
  fs.appendFileSync(ENV_PATH, `\nSESSION_SECRET=${SESSION_SECRET}\n`);
  console.warn('No SESSION_SECRET found — generated one and saved it to backend/.env');
}

if (IS_PROD) app.set('trust proxy', 1); // needed so secure cookies work behind a TLS-terminating proxy

app.use(helmet({ contentSecurityPolicy: false })); // CSP left off: pages use inline scripts/styles throughout

// CORS — allowlist only. Includes common local dev ports (e.g. VS Code Live Server on 5500)
// alongside the app's own origin; extend via ALLOWED_ORIGINS if you deploy behind a real domain.
const allowedOrigins = (process.env.ALLOWED_ORIGINS || 'http://localhost:3000,http://127.0.0.1:3000,http://localhost:5500,http://127.0.0.1:5500')
  .split(',').map(s => s.trim());
const corsMiddleware = cors({
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
    cb(new Error('Not allowed by CORS'));
  },
  credentials: true
});
app.use((req, res, next) => {
  // login-redirect is a plain <form> POST meant to work from any dev origin/port a page
  // happens to be opened from (file://, an arbitrary Live Server port, etc). CORS only
  // gates JS from reading a cross-origin response — a form post can't read the response
  // anyway, so an origin allowlist here just breaks the flow without adding protection.
  if (req.path === '/api/auth/login-redirect') return next();
  corsMiddleware(req, res, next);
});
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Sessions stored in files — survives server restarts (users stay logged in)
const sessionsDir = path.join(__dirname, 'sessions');
fs.mkdirSync(sessionsDir, { recursive: true });
app.use(session({
  store: new FileStore({ path: sessionsDir, ttl: 86400, retries: 0, logFn: ()=>{} }),
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000, sameSite: 'lax', secure: IS_PROD }
}));

// Rate limiter — max 10 login attempts per 15 min per IP (brute force protection)
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again after 15 minutes.' }
});
// General API rate limiter — blunt protection against scripted abuse/scraping of any endpoint
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  // Must be JSON: every frontend call does fetch(...).then(r => r.json()), and express-rate-limit's
  // default message is a plain string sent as text/html, which throws in that .json() parse and
  // fails silently (no toast, nothing happens) instead of surfacing "too many requests" to the user.
  message: { error: 'Too many requests. Please wait a few minutes and try again.' }
});
app.use('/api/', apiLimiter);
app.use(express.static(FRONTEND_DIR));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

['uploads/gallery', 'uploads/videos', 'uploads/talent', 'uploads/avatars', 'uploads/notices'].forEach(dir => {
  fs.mkdirSync(path.join(__dirname, dir), { recursive: true });
});

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const type = req.params.type || 'gallery';
    const allowed = ['gallery', 'videos', 'talent', 'avatars', 'notices'];
    cb(null, path.join(__dirname, 'uploads', allowed.includes(type) ? type : 'gallery'));
  },
  filename: (req, file, cb) => cb(null, uuidv4() + path.extname(file.originalname))
});
// Extension AND declared MIME type must both match a known-safe pairing — rejects e.g. a
// .jpg upload whose browser-declared mimetype is something unexpected (basic mismatch check;
// not a substitute for magic-byte sniffing, but stops naive extension-renaming).
const ALLOWED_UPLOAD_TYPES = {
  '.jpg': ['image/jpeg'], '.jpeg': ['image/jpeg'], '.png': ['image/png'],
  '.gif': ['image/gif'], '.webp': ['image/webp'],
  '.mp4': ['video/mp4'], '.webm': ['video/webm'],
  '.pdf': ['application/pdf']
};
const upload = multer({
  storage, limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const okMimes = ALLOWED_UPLOAD_TYPES[ext];
    if (okMimes && okMimes.includes(file.mimetype)) cb(null, true);
    else cb(new Error('Invalid file type'));
  }
});

// ─── sql.js helpers to mimic better-sqlite3 API ───
let db;

function dbAll(sql, params = []) {
  try {
    const stmt = db.prepare(sql);
    if (params.length) stmt.bind(params);
    const rows = [];
    while (stmt.step()) rows.push(stmt.getAsObject());
    stmt.free();
    return rows;
  } catch (e) { throw e; }
}

function dbGet(sql, params = []) {
  const rows = dbAll(sql, params);
  return rows.length ? rows[0] : undefined;
}

function dbRun(sql, params = []) {
  db.run(sql, params);
  const lastId = dbGet('SELECT last_insert_rowid() as id');
  const changes = db.getRowsModified();
  saveDb();
  return { lastInsertRowid: lastId ? lastId.id : 0, changes };
}

function saveDb() {
  const data = db.export();
  const buffer = Buffer.from(data);
  fs.writeFileSync(DB_PATH, buffer);
}

async function initDb() {
  const SQL = await initSqlJs();
  if (fs.existsSync(DB_PATH)) {
    const buf = fs.readFileSync(DB_PATH);
    db = new SQL.Database(buf);
  } else {
    db = new SQL.Database();
  }

  db.run('PRAGMA foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, uuid TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL, full_name TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('student','institution','admin','alumni','counsellor')),
      phone TEXT, avatar TEXT, institution_id INTEGER, class_info TEXT, gender TEXT, dob TEXT,
      address TEXT, bio TEXT, skills TEXT, is_active INTEGER DEFAULT 1, lang_pref TEXT DEFAULT 'en',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (institution_id) REFERENCES institutions(id)
    );
    CREATE TABLE IF NOT EXISTS institutions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
      type TEXT NOT NULL CHECK(type IN ('higher_secondary','college')),
      code TEXT UNIQUE, address TEXT, principal_name TEXT, contact_phone TEXT, contact_email TEXT,
      website TEXT, total_students INTEGER DEFAULT 0, is_active INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS notices (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL,
      category TEXT DEFAULT 'general',
      priority TEXT DEFAULT 'normal' CHECK(priority IN ('low','normal','high','urgent')),
      attachment TEXT, posted_by INTEGER NOT NULL, institution_id INTEGER,
      target_audience TEXT DEFAULT 'all', is_pinned INTEGER DEFAULT 0, is_active INTEGER DEFAULT 1,
      expires_at DATETIME, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (posted_by) REFERENCES users(id), FOREIGN KEY (institution_id) REFERENCES institutions(id)
    );
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT,
      event_type TEXT DEFAULT 'event' CHECK(event_type IN ('event','competition','workshop','awareness','seminar')),
      venue TEXT, start_date DATETIME NOT NULL, end_date DATETIME, registration_deadline DATETIME,
      max_participants INTEGER, image TEXT, organizer_id INTEGER, institution_id INTEGER,
      is_district_level INTEGER DEFAULT 0, is_active INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (organizer_id) REFERENCES users(id), FOREIGN KEY (institution_id) REFERENCES institutions(id)
    );
    CREATE TABLE IF NOT EXISTS event_registrations (
      id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
      status TEXT DEFAULT 'registered' CHECK(status IN ('registered','attended','cancelled')),
      registered_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (event_id) REFERENCES events(id), FOREIGN KEY (user_id) REFERENCES users(id),
      UNIQUE(event_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS counselling_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, counsellor_id INTEGER,
      request_type TEXT NOT NULL CHECK(request_type IN ('stress','academic','career','personal','mental_health','other')),
      description TEXT, preferred_date DATETIME, preferred_time TEXT,
      status TEXT DEFAULT 'pending' CHECK(status IN ('pending','approved','scheduled','completed','cancelled')),
      session_notes TEXT, is_confidential INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (student_id) REFERENCES users(id), FOREIGN KEY (counsellor_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS discussions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL,
      category TEXT DEFAULT 'general', author_id INTEGER NOT NULL, is_pinned INTEGER DEFAULT 0,
      is_active INTEGER DEFAULT 1, views INTEGER DEFAULT 0, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (author_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS discussion_replies (
      id INTEGER PRIMARY KEY AUTOINCREMENT, discussion_id INTEGER NOT NULL, author_id INTEGER NOT NULL,
      content TEXT NOT NULL, is_active INTEGER DEFAULT 1, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (discussion_id) REFERENCES discussions(id), FOREIGN KEY (author_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS gallery (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT,
      file_path TEXT NOT NULL, file_type TEXT NOT NULL CHECK(file_type IN ('image','video')),
      uploaded_by INTEGER NOT NULL, institution_id INTEGER, category TEXT DEFAULT 'general',
      is_approved INTEGER DEFAULT 0, is_active INTEGER DEFAULT 1, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (uploaded_by) REFERENCES users(id), FOREIGN KEY (institution_id) REFERENCES institutions(id)
    );
    CREATE TABLE IF NOT EXISTS talents (
      id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, title TEXT NOT NULL,
      description TEXT, category TEXT DEFAULT 'other' CHECK(category IN ('art','music','science','sports','literature','technology','other')),
      media_url TEXT, achievement_date TEXT, is_approved INTEGER DEFAULT 0, is_active INTEGER DEFAULT 1,
      likes INTEGER DEFAULT 0, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (student_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS career_resources (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT,
      category TEXT DEFAULT 'general', resource_type TEXT CHECK(resource_type IN ('article','video','session','link')),
      url TEXT, attachment TEXT, posted_by INTEGER, is_active INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (posted_by) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS career_sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT, speaker TEXT,
      session_date DATETIME NOT NULL, venue TEXT, max_seats INTEGER, posted_by INTEGER,
      is_active INTEGER DEFAULT 1, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (posted_by) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS alumni_profiles (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL UNIQUE, graduation_year INTEGER,
      institution_id INTEGER, current_occupation TEXT, company TEXT, expertise TEXT,
      available_for_mentorship INTEGER DEFAULT 0, linkedin TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id), FOREIGN KEY (institution_id) REFERENCES institutions(id)
    );
    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
      message TEXT NOT NULL, type TEXT DEFAULT 'info' CHECK(type IN ('info','event','counselling','notice','system')),
      is_read INTEGER DEFAULT 0, link TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS activity_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, action TEXT NOT NULL, details TEXT,
      ip_address TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS portal_settings (
      key TEXT PRIMARY KEY, value TEXT, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);
  try { db.run('ALTER TABLE users ADD COLUMN is_verified INTEGER DEFAULT 0'); saveDb(); } catch(e) {}
  try { db.run('ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0'); saveDb(); } catch(e) {}
  try { db.run('ALTER TABLE counselling_requests ADD COLUMN preferred_language TEXT'); saveDb(); } catch(e) {}
  try { db.run('ALTER TABLE counselling_requests ADD COLUMN guest_name TEXT'); saveDb(); } catch(e) {}
  try { db.run('ALTER TABLE counselling_requests ADD COLUMN guest_phone TEXT'); saveDb(); } catch(e) {}
  // The public site advertises anonymous appointment booking, but the original schema required a
  // logged-in student_id — anonymous submissions were structurally impossible. SQLite can't drop a
  // NOT NULL constraint via ALTER TABLE, so rebuild the table once, migrating existing rows across.
  const stillRequiresStudent = dbAll("PRAGMA table_info(counselling_requests)").some(c => c.name === 'student_id' && c.notnull === 1);
  if (stillRequiresStudent) {
    db.exec(`
      CREATE TABLE counselling_requests_new (
        id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER, counsellor_id INTEGER,
        request_type TEXT NOT NULL CHECK(request_type IN ('stress','academic','career','personal','mental_health','other')),
        description TEXT, preferred_date DATETIME, preferred_time TEXT,
        status TEXT DEFAULT 'pending' CHECK(status IN ('pending','approved','scheduled','completed','cancelled')),
        session_notes TEXT, is_confidential INTEGER DEFAULT 1,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        preferred_language TEXT, guest_name TEXT, guest_phone TEXT,
        FOREIGN KEY (student_id) REFERENCES users(id), FOREIGN KEY (counsellor_id) REFERENCES users(id)
      );
      INSERT INTO counselling_requests_new (id,student_id,counsellor_id,request_type,description,preferred_date,preferred_time,status,session_notes,is_confidential,created_at,updated_at,preferred_language,guest_name,guest_phone)
        SELECT id,student_id,counsellor_id,request_type,description,preferred_date,preferred_time,status,session_notes,is_confidential,created_at,updated_at,preferred_language,guest_name,guest_phone FROM counselling_requests;
      DROP TABLE counselling_requests;
      ALTER TABLE counselling_requests_new RENAME TO counselling_requests;
    `);
    saveDb();
  }

  // Seed
  const adminExists = dbGet('SELECT id FROM users WHERE role = ?', ['admin']);
  if (!adminExists) {
    const adminPwd = bcrypt.hashSync('admin123', 10);
    dbRun('INSERT INTO users (uuid,email,password,full_name,role) VALUES (?,?,?,?,?)', [uuidv4(), 'admin@dyedc-anantnag.gov.in', adminPwd, 'District Admin', 'admin']);
    const counsellorPwd = bcrypt.hashSync('counsellor123', 10);
    dbRun('INSERT INTO users (uuid,email,password,full_name,role) VALUES (?,?,?,?,?)', [uuidv4(), 'counsellor@dyedc-anantnag.gov.in', counsellorPwd, 'Dr. Counsellor', 'counsellor']);

    const hss = [
      // Anantnag Town & surroundings
      'Govt. HSS Anantnag','Govt. Boys HSS Anantnag','Govt. Girls HSS Anantnag',
      'Govt. Model HSS Anantnag','Govt. HSS Martand','Govt. HSS Aishmuqam',
      'Govt. HSS Sherbagh','Govt. HSS Larkipora','Govt. HSS Nagbal','Govt. HSS Wandhama',
      // Bijbehara
      'Govt. HSS Bijbehara','Govt. Boys HSS Bijbehara','Govt. Girls HSS Bijbehara',
      'Govt. HSS Lal Chowk Bijbehara','Govt. HSS Naidkhai','Govt. HSS Arwani',
      // Pahalgam
      'Govt. HSS Pahalgam','Govt. Boys HSS Pahalgam','Govt. Girls HSS Pahalgam',
      'Govt. HSS Mughal Maidan','Govt. HSS Daksum',
      // Kokernag
      'Govt. HSS Kokernag','Govt. Girls HSS Kokernag','Govt. HSS Devsar',
      'Govt. HSS Dialgam','Govt. HSS Wanpoh','Govt. HSS Khiram',
      // Dooru / Doru Shahabad
      'Govt. HSS Dooru','Govt. Girls HSS Dooru','Govt. HSS Doru Shahabad',
      'Govt. HSS Nowpora','Govt. HSS Tarigam',
      // Shangus
      'Govt. HSS Shangus','Govt. Girls HSS Shangus','Govt. HSS Kund',
      'Govt. HSS Panzath','Govt. HSS Vailoo',
      // Achabal
      'Govt. HSS Achabal','Govt. Girls HSS Achabal','Govt. HSS Kaprin',
      'Govt. HSS Dachnipora','Govt. HSS Urlar',
      // Mattan
      'Govt. HSS Mattan','Govt. Girls HSS Mattan','Govt. HSS Harnag',
      'Govt. HSS Sagam','Govt. HSS Bongam',
      // Qazigund
      'Govt. HSS Qazigund','Govt. Girls HSS Qazigund','Govt. HSS Yaripora',
      'Govt. HSS Wagad','Govt. HSS Noorabad',
      // Verinag
      'Govt. HSS Verinag','Govt. Girls HSS Verinag','Govt. HSS Nehama',
      'Govt. HSS Trenz','Govt. HSS Newa',
      // Breng
      'Govt. HSS Breng','Govt. HSS Khovripora','Govt. HSS Wusan',
      'Govt. HSS Frisal','Govt. HSS Hallan',
      // Larnoo
      'Govt. HSS Larnoo','Govt. Girls HSS Larnoo','Govt. HSS Chittergul',
      'Govt. HSS Hirpora','Govt. HSS Manzgam',
      // Srigufwara
      'Govt. HSS Srigufwara','Govt. Girls HSS Srigufwara','Govt. HSS Sallar',
      'Govt. Girls HSS Sallar',
      // Other zones
      'Govt. HSS Awantipora Road Anantnag','Govt. HSS Damhal Hanji Pora',
      'Govt. HSS Kishtwar Road Anantnag','Govt. HSS Islamabad'
    ];
    const cols = [
      'Govt. Degree College Anantnag',
      'Govt. Degree College Bijbehara',
      'Govt. Degree College Pahalgam',
      'Women\'s College Anantnag',
      'Govt. Degree College Dooru',
      'Govt. Degree College Kokernag',
      'Govt. Degree College Qazigund',
      'Govt. Degree College Achabal',
      'Govt. Polytechnic Anantnag',
      'Govt. College of Education Anantnag'
    ];
    hss.forEach((n, i) => dbRun('INSERT INTO institutions (name,type,code) VALUES (?,?,?)', [n, 'higher_secondary', `HSS${String(i+1).padStart(3,'0')}`]));
    cols.forEach((n, i) => dbRun('INSERT INTO institutions (name,type,code) VALUES (?,?,?)', [n, 'college', `COL${String(i+1).padStart(3,'0')}`]));

    const admin = dbGet('SELECT id FROM users WHERE role = ?', ['admin']);
    dbRun('INSERT INTO notices (title,content,category,priority,posted_by,target_audience) VALUES (?,?,?,?,?,?)', ['Welcome to DYEDC Portal','The District Youth Empowerment & Development Centre portal is now live.','general','high',admin.id,'all']);
    dbRun('INSERT INTO notices (title,content,category,priority,posted_by,target_audience) VALUES (?,?,?,?,?,?)', ['Free Counselling Sessions Available','Book your free counselling appointment through the portal.','counselling','normal',admin.id,'students']);
    dbRun('INSERT INTO notices (title,content,category,priority,posted_by,target_audience) VALUES (?,?,?,?,?,?)', ['District Level Essay Competition','Participate in the district-level essay competition on "Youth & Digital India".','event','normal',admin.id,'all']);
    dbRun('INSERT INTO events (title,description,event_type,venue,start_date,end_date,registration_deadline,organizer_id,is_district_level) VALUES (?,?,?,?,?,?,?,?,?)', ['District Youth Leadership Workshop','A 2-day workshop on leadership skills.','workshop','Town Hall Anantnag','2026-07-15','2026-07-16','2026-07-10',admin.id,1]);
    dbRun('INSERT INTO events (title,description,event_type,venue,start_date,end_date,registration_deadline,organizer_id,is_district_level) VALUES (?,?,?,?,?,?,?,?,?)', ['Inter-School Science Exhibition','Showcase your science projects.','competition','GDC Anantnag','2026-08-01','2026-08-02','2026-07-25',admin.id,1]);
    dbRun('INSERT INTO career_resources (title,description,category,resource_type,posted_by) VALUES (?,?,?,?,?)', ['UPSC Civil Services Guide','Complete roadmap for UPSC preparation.','competitive_exams','article',admin.id]);
    dbRun('INSERT INTO career_resources (title,description,category,resource_type,posted_by) VALUES (?,?,?,?,?)', ['Engineering vs Medical','Detailed comparison of career paths after 12th.','career_options','article',admin.id]);

    // Seed demo institution account linked to first HSS
    const firstInst = dbGet("SELECT id FROM institutions WHERE code='HSS001'");
    if (firstInst) {
      const instPwd = bcrypt.hashSync('institution123', 10);
      dbRun('INSERT INTO users (uuid,email,password,full_name,role,institution_id) VALUES (?,?,?,?,?,?)',
        [uuidv4(), 'hss.anantnag@dyedc.gov.in', instPwd, 'Govt. HSS Anantnag', 'institution', firstInst.id]);
    }

    saveDb();
  }
}

// Auth middleware
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Please login first' });
  next();
}
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Please login first' });
    if (!roles.includes(req.session.role)) return res.status(403).json({ error: 'Access denied' });
    next();
  };
}

// Routes
app.get('/', (req, res) => res.sendFile(path.join(FRONTEND_DIR, 'index.html')));
app.get('/admin', (req, res) => res.sendFile(path.join(FRONTEND_DIR, 'admin.html')));
app.get('/student', (req, res) => res.sendFile(path.join(FRONTEND_DIR, 'student.html')));
app.get('/alumni', (req, res) => res.sendFile(path.join(FRONTEND_DIR, 'alumni.html')));
app.get('/institution', (req, res) => res.sendFile(path.join(FRONTEND_DIR, 'institution.html')));

// AUTH
app.post('/api/auth/register', (req, res) => {
  try {
    const { email, password, full_name, role, phone, institution_id, institution_type, class_info, gender, dob } = req.body;
    if (!email || !password || !full_name) return res.status(400).json({ error: 'Email, password & name required' });
    const userRole = ['student','alumni','institution'].includes(role) ? role : 'student';
    const existing = dbGet('SELECT id FROM users WHERE email = ?', [email]);
    if (existing) return res.status(409).json({ error: 'Email already registered' });
    const hash = bcrypt.hashSync(password, 10);
    const uuid = uuidv4();
    // Institution accounts self-register their own institution row, and own it
    let linkedInstitutionId = institution_id || null;
    if (userRole === 'institution') {
      const type = institution_type === 'higher_secondary' ? 'higher_secondary' : 'college';
      const instR = dbRun('INSERT INTO institutions (name,type,contact_email,contact_phone) VALUES (?,?,?,?)',
        [full_name, type, email, phone || null]);
      linkedInstitutionId = instR.lastInsertRowid;
    }
    const r = dbRun('INSERT INTO users (uuid,email,password,full_name,role,phone,institution_id,class_info,gender,dob) VALUES (?,?,?,?,?,?,?,?,?,?)',
      [uuid, email, hash, full_name, userRole, phone||null, linkedInstitutionId, class_info||null, gender||null, dob||null]);
    req.session.userId = r.lastInsertRowid;
    req.session.role = userRole;
    dbRun('INSERT INTO activity_log (user_id,action,details) VALUES (?,?,?)', [r.lastInsertRowid, 'register', `New ${userRole}`]);
    res.json({ success: true, user: { id: r.lastInsertRowid, uuid, full_name, role: userRole, email } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/auth/login', loginLimiter, (req, res) => {
  try {
    const { email, password } = req.body;
    const user = dbGet('SELECT * FROM users WHERE email = ? AND is_active = 1', [email]);
    if (!user || !bcrypt.compareSync(password, user.password)) return res.status(401).json({ error: 'Invalid credentials' });
    req.session.userId = user.id;
    req.session.role = user.role;
    dbRun('INSERT INTO activity_log (user_id,action) VALUES (?,?)', [user.id, 'login']);
    const { password: _, ...safeUser } = user;
    res.json({ success: true, user: safeUser });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Form-POST login endpoint — used when index.html is opened from Live Server (port 5500)
// A browser form POST sets the session cookie correctly even cross-origin, then redirects.
app.post('/api/auth/login-redirect', loginLimiter, express.urlencoded({ extended: false }), (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.redirect('/?login_error=missing');
    const user = dbGet('SELECT * FROM users WHERE email = ? AND is_active = 1', [email]);
    if (!user || !bcrypt.compareSync(password, user.password)) return res.redirect('/?login_error=invalid');
    req.session.userId = user.id;
    req.session.role = user.role;
    dbRun('INSERT INTO activity_log (user_id,action) VALUES (?,?)', [user.id, 'login']);
    const roleRoutes = { admin: '/admin', counsellor: '/admin', student: '/student', institution: '/institution', alumni: '/alumni' };
    const dest = roleRoutes[user.role] || '/';
    res.redirect(dest);
  } catch (e) { res.redirect('/?login_error=server'); }
});

app.post('/api/auth/logout', (req, res) => { req.session.destroy(); res.json({ success: true }); });

app.get('/api/auth/me', requireAuth, (req, res) => {
  const user = dbGet('SELECT id,uuid,email,full_name,role,phone,avatar,institution_id,class_info,gender,bio,skills,lang_pref,must_change_password,created_at FROM users WHERE id=?', [req.session.userId]);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.institution_id) user.institution = dbGet('SELECT name,type FROM institutions WHERE id=?', [user.institution_id]);
  res.json(user);
});

app.put('/api/auth/profile', requireAuth, (req, res) => {
  const { full_name, phone, bio, skills, lang_pref, class_info, gender, dob, address } = req.body;
  dbRun('UPDATE users SET full_name=COALESCE(?,full_name),phone=COALESCE(?,phone),bio=COALESCE(?,bio),skills=COALESCE(?,skills),lang_pref=COALESCE(?,lang_pref),class_info=COALESCE(?,class_info),gender=COALESCE(?,gender),dob=COALESCE(?,dob),address=COALESCE(?,address),updated_at=CURRENT_TIMESTAMP WHERE id=?',
    [full_name||null, phone||null, bio||null, skills||null, lang_pref||null, class_info||null, gender||null, dob||null, address||null, req.session.userId]);
  res.json({ success: true });
});
app.put('/api/auth/avatar', requireAuth, upload.single('avatar'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const filePath = `/uploads/avatars/${req.file.filename}`;
  dbRun('UPDATE users SET avatar=?,updated_at=CURRENT_TIMESTAMP WHERE id=?', [filePath, req.session.userId]);
  saveDb();
  res.json({ success: true, path: filePath });
});

// Self-service password change — used both for voluntary changes and to clear
// must_change_password after an admin/institution-issued temp password.
app.post('/api/auth/change-password', requireAuth, (req, res) => {
  try {
    const { current_password, new_password } = req.body;
    if (!current_password || !new_password) return res.status(400).json({ error: 'Both fields required' });
    if (new_password.length < 8) return res.status(400).json({ error: 'New password must be at least 8 characters' });
    const user = dbGet('SELECT * FROM users WHERE id=?', [req.session.userId]);
    if (!user || !bcrypt.compareSync(current_password, user.password)) return res.status(401).json({ error: 'Current password is incorrect' });
    const hash = bcrypt.hashSync(new_password, 10);
    dbRun('UPDATE users SET password=?,must_change_password=0,updated_at=CURRENT_TIMESTAMP WHERE id=?', [hash, req.session.userId]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// INSTITUTIONS
app.get('/api/institutions', (req, res) => {
  const { type } = req.query;
  let q = 'SELECT * FROM institutions WHERE is_active=1';
  const p = [];
  if (type) { q += ' AND type=?'; p.push(type); }
  q += ' ORDER BY name';
  res.json(dbAll(q, p));
});
// Scoped "my institution" routes — must be registered before the /:id route below
app.get('/api/institutions/me', requireRole('institution'), (req, res) => {
  const user = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
  if (!user || !user.institution_id) return res.status(404).json({ error: 'No institution linked to this account' });
  const inst = dbGet('SELECT * FROM institutions WHERE id=?', [user.institution_id]);
  if (!inst) return res.status(404).json({ error: 'Not found' });
  inst.student_count = (dbGet('SELECT COUNT(*) as c FROM users WHERE institution_id=? AND role="student"', [inst.id]) || {}).c || 0;
  inst.notice_count = (dbGet('SELECT COUNT(*) as c FROM notices WHERE institution_id=? AND is_active=1', [inst.id]) || {}).c || 0;
  inst.event_count = (dbGet('SELECT COUNT(*) as c FROM events WHERE institution_id=? AND is_active=1', [inst.id]) || {}).c || 0;
  res.json(inst);
});
app.get('/api/institutions/me/students', requireRole('institution'), (req, res) => {
  const user = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
  if (!user || !user.institution_id) return res.status(404).json({ error: 'No institution linked to this account' });
  res.json(dbAll('SELECT id,full_name,email,class_info,gender,created_at FROM users WHERE institution_id=? AND role="student" AND is_active=1 ORDER BY created_at DESC', [user.institution_id]));
});
app.get('/api/institutions/:id', (req, res) => {
  const inst = dbGet('SELECT * FROM institutions WHERE id=?', [req.params.id]);
  if (!inst) return res.status(404).json({ error: 'Not found' });
  inst.student_count = (dbGet('SELECT COUNT(*) as c FROM users WHERE institution_id=? AND role="student"', [req.params.id]) || {}).c || 0;
  res.json(inst);
});
app.post('/api/institutions', requireRole('admin'), (req, res) => {
  const { name, type, code, address, principal_name, contact_phone, contact_email } = req.body;
  const r = dbRun('INSERT INTO institutions (name,type,code,address,principal_name,contact_phone,contact_email) VALUES (?,?,?,?,?,?,?)',
    [name, type, code||null, address||null, principal_name||null, contact_phone||null, contact_email||null]);
  res.json({ success: true, id: r.lastInsertRowid });
});
app.put('/api/institutions/:id', requireRole('admin','institution'), (req, res) => {
  if (req.session.role === 'institution') {
    const user = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
    if (!user || String(user.institution_id) !== String(req.params.id)) return res.status(403).json({ error: 'You can only edit your own institution' });
  }
  const { name, address, principal_name, contact_phone, contact_email, website } = req.body;
  dbRun('UPDATE institutions SET name=COALESCE(?,name),address=COALESCE(?,address),principal_name=COALESCE(?,principal_name),contact_phone=COALESCE(?,contact_phone),contact_email=COALESCE(?,contact_email),website=COALESCE(?,website) WHERE id=?',
    [name, address, principal_name, contact_phone, contact_email, website, req.params.id]);
  res.json({ success: true });
});

// NOTICES
app.get('/api/notices', (req, res) => {
  const { category, audience, institution_id } = req.query;
  let q = `SELECT n.*, u.full_name as author_name, i.name as institution_name FROM notices n LEFT JOIN users u ON n.posted_by=u.id LEFT JOIN institutions i ON n.institution_id=i.id WHERE n.is_active=1`;
  const p = [];
  if (category) { q += ' AND n.category=?'; p.push(category); }
  if (audience) { q += ' AND (n.target_audience=? OR n.target_audience="all")'; p.push(audience); }
  if (institution_id) { q += ' AND n.institution_id=?'; p.push(institution_id); }
  q += ' ORDER BY n.is_pinned DESC, n.created_at DESC LIMIT 50';
  res.json(dbAll(q, p));
});
app.post('/api/notices', requireRole('admin','institution','counsellor'), (req, res) => {
  const { title, content, category, priority, target_audience, is_pinned, expires_at } = req.body;
  // Institution accounts may only post under their own institution_id, never spoof another
  let instId = req.body.institution_id || null;
  if (req.session.role === 'institution') {
    const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
    instId = (u && u.institution_id) || null;
  }
  const r = dbRun('INSERT INTO notices (title,content,category,priority,posted_by,institution_id,target_audience,is_pinned,expires_at) VALUES (?,?,?,?,?,?,?,?,?)',
    [title, content, category||'general', priority||'normal', req.session.userId, instId, target_audience||'all', is_pinned?1:0, expires_at||null]);
  const students = dbAll('SELECT id FROM users WHERE role="student" AND is_active=1');
  students.forEach(s => dbRun('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)', [s.id, 'New Notice', title, 'notice']));
  res.json({ success: true, id: r.lastInsertRowid });
});
app.put('/api/notices/:id', requireRole('admin','institution','counsellor'), (req, res) => {
  const { title, content, category, priority, target_audience, is_pinned, expires_at } = req.body;
  dbRun('UPDATE notices SET title=COALESCE(?,title),content=COALESCE(?,content),category=COALESCE(?,category),priority=COALESCE(?,priority),target_audience=COALESCE(?,target_audience),is_pinned=COALESCE(?,is_pinned),expires_at=COALESCE(?,expires_at) WHERE id=?',
    [title, content, category, priority, target_audience, is_pinned!=null?is_pinned:null, expires_at||null, req.params.id]);
  res.json({ success: true });
});
app.delete('/api/notices/:id', requireRole('admin','institution','counsellor'), (req, res) => {
  if (req.session.role === 'institution') {
    const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
    const n = dbGet('SELECT institution_id FROM notices WHERE id=?', [req.params.id]);
    if (!n || !u || n.institution_id !== u.institution_id) return res.status(403).json({ error: 'Not your notice' });
  }
  dbRun('UPDATE notices SET is_active=0 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});

// EVENTS
app.get('/api/events', (req, res) => {
  const { type, upcoming, institution_id } = req.query;
  let q = `SELECT e.*, u.full_name as organizer_name, i.name as institution_name, (SELECT COUNT(*) FROM event_registrations WHERE event_id=e.id AND status='registered') as registrations FROM events e LEFT JOIN users u ON e.organizer_id=u.id LEFT JOIN institutions i ON e.institution_id=i.id WHERE e.is_active=1`;
  const p = [];
  if (type) { q += ' AND e.event_type=?'; p.push(type); }
  if (upcoming === '1') q += ' AND e.start_date >= date("now")';
  if (institution_id) { q += ' AND e.institution_id=?'; p.push(institution_id); }
  q += ' ORDER BY e.start_date ASC LIMIT 50';
  res.json(dbAll(q, p));
});
// Must be before /:id to avoid Express treating "my-registrations" as an id
app.get('/api/events/my-registrations', requireAuth, (req, res) => {
  res.json(dbAll('SELECT er.*, e.title, e.event_type, e.start_date, e.venue FROM event_registrations er JOIN events e ON er.event_id=e.id WHERE er.user_id=? ORDER BY e.start_date ASC', [req.session.userId]));
});
app.get('/api/events/:id', (req, res) => {
  const event = dbGet('SELECT e.*, u.full_name as organizer_name FROM events e LEFT JOIN users u ON e.organizer_id=u.id WHERE e.id=?', [req.params.id]);
  if (!event) return res.status(404).json({ error: 'Not found' });
  event.registrations = dbAll('SELECT er.*, u.full_name, u.email FROM event_registrations er JOIN users u ON er.user_id=u.id WHERE er.event_id=?', [req.params.id]);
  res.json(event);
});
app.post('/api/events', requireRole('admin','institution','counsellor'), (req, res) => {
  const { title, description, event_type, venue, start_date, end_date, registration_deadline, max_participants, is_district_level } = req.body;
  // Institution accounts may only post under their own institution_id, never spoof another
  let instId = req.body.institution_id || null;
  if (req.session.role === 'institution') {
    const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
    instId = (u && u.institution_id) || null;
  }
  const r = dbRun('INSERT INTO events (title,description,event_type,venue,start_date,end_date,registration_deadline,max_participants,organizer_id,institution_id,is_district_level) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
    [title, description||null, event_type||'event', venue||null, start_date, end_date||null, registration_deadline||null, max_participants||null, req.session.userId, instId, is_district_level?1:0]);
  res.json({ success: true, id: r.lastInsertRowid });
});
app.post('/api/events/:id/register', requireAuth, (req, res) => {
  try {
    const event = dbGet('SELECT * FROM events WHERE id=? AND is_active=1', [req.params.id]);
    if (!event) return res.status(404).json({ error: 'Event not found' });
    if (event.registration_deadline && new Date(event.registration_deadline) < new Date()) return res.status(400).json({ error: 'Registration deadline passed' });
    if (event.max_participants) {
      const count = (dbGet('SELECT COUNT(*) as c FROM event_registrations WHERE event_id=? AND status="registered"', [req.params.id]) || {}).c || 0;
      if (count >= event.max_participants) return res.status(400).json({ error: 'Event is full' });
    }
    dbRun('INSERT INTO event_registrations (event_id,user_id) VALUES (?,?)', [req.params.id, req.session.userId]);
    dbRun('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)', [req.session.userId, 'Event Registered', `You registered for: ${event.title}`, 'event']);
    res.json({ success: true });
  } catch (e) {
    if (e.message.includes('UNIQUE')) return res.status(409).json({ error: 'Already registered' });
    res.status(500).json({ error: e.message });
  }
});
app.delete('/api/events/:id/register', requireAuth, (req, res) => {
  dbRun('UPDATE event_registrations SET status="cancelled" WHERE event_id=? AND user_id=?', [req.params.id, req.session.userId]);
  res.json({ success: true });
});

// COUNSELLING
// Public, minimal counsellor directory for the anonymous "Book Appointment" page —
// deliberately excludes email/phone/institution (those stay admin-only via /api/admin/counsellors).
// Excludes the original seeded demo account ("Dr. Counsellor") — it's a real, fully functional
// account (still assignable by admin via /api/admin/counsellors), just not a real display name
// fit for the public-facing counsellor directory.
app.get('/api/counsellors/public', (req, res) => {
  res.json(dbAll(`SELECT id, full_name, bio FROM users WHERE role='counsellor' AND is_active=1 AND full_name != 'Dr. Counsellor' ORDER BY full_name`));
});
app.get('/api/counselling', requireAuth, (req, res) => {
  if (req.session.role === 'admin' || req.session.role === 'counsellor') {
    // LEFT JOIN on the student — anonymous requests have no student_id, and must still show up.
    let q = `SELECT cr.*, u.full_name as student_name, u.email as student_email, u.phone as student_phone, c.full_name as counsellor_name, i.name as institution_name FROM counselling_requests cr LEFT JOIN users u ON cr.student_id=u.id LEFT JOIN users c ON cr.counsellor_id=c.id LEFT JOIN institutions i ON u.institution_id=i.id WHERE 1=1`;
    const p = [];
    if (req.query.mine === '1' && req.session.role === 'counsellor') { q += ' AND cr.counsellor_id=?'; p.push(req.session.userId); }
    if (req.query.type) { q += ' AND cr.request_type=?'; p.push(req.query.type); }
    if (req.query.status) { q += ' AND cr.status=?'; p.push(req.query.status); }
    q += ' ORDER BY cr.created_at DESC';
    res.json(dbAll(q, p));
  } else {
    res.json(dbAll('SELECT cr.*, c.full_name as counsellor_name FROM counselling_requests cr LEFT JOIN users c ON cr.counsellor_id=c.id WHERE cr.student_id=? ORDER BY cr.created_at DESC', [req.session.userId]));
  }
});
// No requireAuth — the public site allows booking without creating an account. Logged-in users
// still get their request tied to their account as before; anonymous visitors must at least give
// a name (enforced here too, not just client-side) so the Centre has someone to ask for on arrival.
// Note: counsellor_id is intentionally NOT accepted here — students/visitors cannot pick a
// counsellor at request time. Assignment is admin/counsellor-only, done afterward via PUT below.
app.post('/api/counselling', (req, res) => {
  const { request_type, description, preferred_date, preferred_time, preferred_language, full_name, phone } = req.body;
  if (!request_type) return res.status(400).json({ error: 'Request type required' });
  if (!req.session.userId && !(full_name || '').trim()) return res.status(400).json({ error: 'Full name is required' });
  const studentId = req.session.userId || null;
  const r = dbRun('INSERT INTO counselling_requests (student_id,request_type,description,preferred_date,preferred_time,preferred_language,guest_name,guest_phone) VALUES (?,?,?,?,?,?,?,?)',
    [studentId, request_type, description||null, preferred_date||null, preferred_time||null, preferred_language||null, studentId ? null : (full_name||null), studentId ? null : (phone||null)]);
  dbAll('SELECT id FROM users WHERE role IN ("counsellor","admin") AND is_active=1').forEach(c =>
    dbRun('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)', [c.id, 'New Counselling Request', `${request_type} counselling requested`, 'counselling']));
  res.json({ success: true, id: r.lastInsertRowid });
});
app.put('/api/counselling/:id', requireRole('admin','counsellor'), (req, res) => {
  const { status, session_notes, preferred_date, preferred_time } = req.body;
  // Only admin may (re)assign a counsellor — a counsellor account can update status/notes/timing
  // on any request, but not hand it to themselves or anyone else. Silently ignore rather than
  // error, since the field is simply absent from a counsellor's version of this form.
  const counsellor_id = req.session.role === 'admin' ? req.body.counsellor_id : undefined;
  const before = dbGet('SELECT student_id, counsellor_id FROM counselling_requests WHERE id=?', [req.params.id]);
  // sql.js rejects `undefined` bind params outright (unlike `null`) — a caller omitting a field
  // entirely, rather than sending it as null, would otherwise 500 with an opaque error.
  dbRun('UPDATE counselling_requests SET status=COALESCE(?,status),counsellor_id=COALESCE(?,counsellor_id),session_notes=COALESCE(?,session_notes),preferred_date=COALESCE(?,preferred_date),preferred_time=COALESCE(?,preferred_time),updated_at=CURRENT_TIMESTAMP WHERE id=?',
    [status ?? null, counsellor_id ?? null, session_notes ?? null, preferred_date ?? null, preferred_time ?? null, req.params.id]);
  const cr = dbGet('SELECT student_id, counsellor_id FROM counselling_requests WHERE id=?', [req.params.id]);
  if (cr && cr.student_id && status) dbRun('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)', [cr.student_id, 'Counselling Update', `Your request has been ${status}`, 'counselling']);
  // Distinct notification specifically for a fresh counsellor assignment — the generic status
  // message above doesn't mention it, and admin may assign a counsellor without changing status.
  if (cr && cr.student_id && counsellor_id && (!before || before.counsellor_id !== cr.counsellor_id)) {
    const counsellor = dbGet('SELECT full_name FROM users WHERE id=?', [cr.counsellor_id]);
    if (counsellor) dbRun('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)',
      [cr.student_id, 'Counsellor Assigned', `${counsellor.full_name} has been assigned to your counselling request.`, 'counselling']);
  }
  res.json({ success: true });
});
// Student cancel their own pending counselling request
app.put('/api/counselling/:id/status', requireAuth, (req, res) => {
  const cr = dbGet('SELECT student_id, status FROM counselling_requests WHERE id=?', [req.params.id]);
  if (!cr) return res.status(404).json({ error: 'Not found' });
  const isOwner = cr.student_id === req.session.userId;
  const isStaff = ['admin','counsellor'].includes(req.session.role);
  if (!isOwner && !isStaff) return res.status(403).json({ error: 'Not authorized' });
  if (isOwner && req.body.status !== 'cancelled') return res.status(403).json({ error: 'Students can only cancel requests' });
  if (isOwner && cr.status !== 'pending') return res.status(400).json({ error: 'Only pending requests can be cancelled' });
  dbRun('UPDATE counselling_requests SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?', [req.body.status, req.params.id]);
  res.json({ success: true });
});

// DISCUSSIONS
app.get('/api/discussions', (req, res) => {
  const { category } = req.query;
  let q = `SELECT d.*, u.full_name as author_name, u.role as author_role, (SELECT COUNT(*) FROM discussion_replies WHERE discussion_id=d.id AND is_active=1) as reply_count FROM discussions d JOIN users u ON d.author_id=u.id WHERE d.is_active=1`;
  const p = [];
  if (category) { q += ' AND d.category=?'; p.push(category); }
  q += ' ORDER BY d.is_pinned DESC, d.created_at DESC LIMIT 50';
  res.json(dbAll(q, p));
});
app.get('/api/discussions/:id', (req, res) => {
  const disc = dbGet('SELECT d.*, u.full_name as author_name FROM discussions d JOIN users u ON d.author_id=u.id WHERE d.id=?', [req.params.id]);
  if (!disc) return res.status(404).json({ error: 'Not found' });
  dbRun('UPDATE discussions SET views=views+1 WHERE id=?', [req.params.id]);
  disc.replies = dbAll('SELECT r.*, u.full_name as author_name, u.role as author_role FROM discussion_replies r JOIN users u ON r.author_id=u.id WHERE r.discussion_id=? AND r.is_active=1 ORDER BY r.created_at ASC', [req.params.id]);
  res.json(disc);
});
app.post('/api/discussions', requireAuth, (req, res) => {
  const { title, content, category } = req.body;
  if (!title || !content) return res.status(400).json({ error: 'Title and content required' });
  const r = dbRun('INSERT INTO discussions (title,content,category,author_id) VALUES (?,?,?,?)', [title, content, category||'general', req.session.userId]);
  res.json({ success: true, id: r.lastInsertRowid });
});
app.post('/api/discussions/:id/reply', requireAuth, (req, res) => {
  if (!req.body.content) return res.status(400).json({ error: 'Content required' });
  dbRun('INSERT INTO discussion_replies (discussion_id,author_id,content) VALUES (?,?,?)', [req.params.id, req.session.userId, req.body.content]);
  res.json({ success: true });
});

// GALLERY
app.get('/api/gallery', (req, res) => {
  const { type, category } = req.query;
  const isAdmin = req.session.role === 'admin';
  let q = `SELECT g.*, u.full_name as uploader_name, i.name as institution_name FROM gallery g LEFT JOIN users u ON g.uploaded_by=u.id LEFT JOIN institutions i ON g.institution_id=i.id WHERE g.is_active=1`;
  if (!isAdmin) q += ' AND g.is_approved=1';
  const p = [];
  if (type) { q += ' AND g.file_type=?'; p.push(type); }
  if (category) { q += ' AND g.category=?'; p.push(category); }
  q += ' ORDER BY g.created_at DESC LIMIT 100';
  res.json(dbAll(q, p));
});
app.post('/api/gallery/:type', requireAuth, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'File required' });
  const fileType = /mp4|webm/.test(path.extname(req.file.filename)) ? 'video' : 'image';
  const filePath = `/uploads/${req.params.type}/${req.file.filename}`;
  const autoApprove = ['admin','institution'].includes(req.session.role) ? 1 : 0;
  const r = dbRun('INSERT INTO gallery (title,description,file_path,file_type,uploaded_by,institution_id,category,is_approved) VALUES (?,?,?,?,?,?,?,?)',
    [req.body.title||req.file.originalname, req.body.description||null, filePath, fileType, req.session.userId, req.body.institution_id||null, req.body.category||'general', autoApprove]);
  res.json({ success: true, id: r.lastInsertRowid, path: filePath });
});
app.put('/api/gallery/:id/approve', requireRole('admin'), (req, res) => {
  dbRun('UPDATE gallery SET is_approved=1 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});
app.delete('/api/gallery/:id', requireAuth, (req, res) => {
  const item = dbGet('SELECT uploaded_by, institution_id FROM gallery WHERE id=?', [req.params.id]);
  if (!item) return res.status(404).json({ error: 'Not found' });
  const isOwner = item.uploaded_by === req.session.userId;
  const isAdmin = req.session.role === 'admin';
  let isOwnInstitution = false;
  if (req.session.role === 'institution') {
    const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
    isOwnInstitution = !!(u && item.institution_id && u.institution_id === item.institution_id);
  }
  if (!isAdmin && !isOwner && !isOwnInstitution) return res.status(403).json({ error: 'Not authorized to delete this item' });
  dbRun('UPDATE gallery SET is_active=0 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});

// TALENT SHOWCASE
app.get('/api/talents', (req, res) => {
  const { category } = req.query;
  const isAdmin = req.session.role === 'admin';
  let q = `SELECT t.*, u.full_name as student_name, i.name as institution_name FROM talents t JOIN users u ON t.student_id=u.id LEFT JOIN institutions i ON u.institution_id=i.id WHERE t.is_active=1`;
  if (!isAdmin) q += ' AND t.is_approved=1';
  const p = [];
  if (category) { q += ' AND t.category=?'; p.push(category); }
  q += ' ORDER BY t.created_at DESC LIMIT 100';
  res.json(dbAll(q, p));
});
app.post('/api/talents', requireAuth, (req, res) => {
  const { title, description, category, media_url, achievement_date } = req.body;
  if (!title) return res.status(400).json({ error: 'Title required' });
  const r = dbRun('INSERT INTO talents (student_id,title,description,category,media_url,achievement_date) VALUES (?,?,?,?,?,?)',
    [req.session.userId, title, description||null, category||'other', media_url||null, achievement_date||null]);
  res.json({ success: true, id: r.lastInsertRowid });
});
app.put('/api/talents/:id/approve', requireRole('admin'), (req, res) => {
  dbRun('UPDATE talents SET is_approved=1 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});
app.post('/api/talents/:id/like', requireAuth, (req, res) => {
  dbRun('UPDATE talents SET likes=likes+1 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});

// CAREER GUIDANCE
app.get('/api/career/resources', (req, res) => {
  const { category, type } = req.query;
  let q = 'SELECT * FROM career_resources WHERE is_active=1'; const p = [];
  if (category) { q += ' AND category=?'; p.push(category); }
  if (type) { q += ' AND resource_type=?'; p.push(type); }
  q += ' ORDER BY created_at DESC';
  res.json(dbAll(q, p));
});
app.post('/api/career/resources', requireRole('admin','counsellor'), (req, res) => {
  const { title, description, category, resource_type, url } = req.body;
  const r = dbRun('INSERT INTO career_resources (title,description,category,resource_type,url,posted_by) VALUES (?,?,?,?,?,?)',
    [title, description||null, category||null, resource_type||null, url||null, req.session.userId]);
  res.json({ success: true, id: r.lastInsertRowid });
});
app.delete('/api/career/resources/:id', requireRole('admin'), (req, res) => {
  dbRun('UPDATE career_resources SET is_active=0 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});
app.get('/api/career/sessions', (req, res) => {
  res.json(dbAll('SELECT * FROM career_sessions WHERE is_active=1 ORDER BY session_date ASC'));
});
app.post('/api/career/sessions', requireRole('admin','counsellor'), (req, res) => {
  const { title, description, speaker, session_date, venue, max_seats } = req.body;
  const r = dbRun('INSERT INTO career_sessions (title,description,speaker,session_date,venue,max_seats,posted_by) VALUES (?,?,?,?,?,?,?)',
    [title, description||null, speaker||null, session_date, venue||null, max_seats||null, req.session.userId]);
  res.json({ success: true, id: r.lastInsertRowid });
});

app.delete('/api/career/sessions/:id', requireRole('admin'), (req, res) => {
  dbRun('UPDATE career_sessions SET is_active=0 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});

// ALUMNI
app.get('/api/alumni', (req, res) => {
  res.json(dbAll('SELECT ap.*, u.full_name, u.email, u.avatar, u.is_active, u.is_verified, i.name as institution_name FROM alumni_profiles ap JOIN users u ON ap.user_id=u.id LEFT JOIN institutions i ON ap.institution_id=i.id ORDER BY ap.created_at DESC'));
});
app.post('/api/alumni/profile', requireAuth, (req, res) => {
  const { graduation_year, institution_id, current_occupation, company, expertise, available_for_mentorship, linkedin } = req.body;
  dbRun('UPDATE users SET role="alumni" WHERE id=? AND role="student"', [req.session.userId]);
  try {
    dbRun('INSERT INTO alumni_profiles (user_id,graduation_year,institution_id,current_occupation,company,expertise,available_for_mentorship,linkedin) VALUES (?,?,?,?,?,?,?,?)',
      [req.session.userId, graduation_year||null, institution_id||null, current_occupation||null, company||null, expertise||null, available_for_mentorship?1:0, linkedin||null]);
  } catch (e) {
    if (e.message.includes('UNIQUE')) {
      dbRun('UPDATE alumni_profiles SET graduation_year=?,institution_id=?,current_occupation=?,company=?,expertise=?,available_for_mentorship=?,linkedin=? WHERE user_id=?',
        [graduation_year||null, institution_id||null, current_occupation||null, company||null, expertise||null, available_for_mentorship?1:0, linkedin||null, req.session.userId]);
    } else throw e;
  }
  res.json({ success: true });
});

// NOTIFICATIONS
app.get('/api/notifications', requireAuth, (req, res) => {
  const notifs = dbAll('SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 50', [req.session.userId]);
  const unread = (dbGet('SELECT COUNT(*) as c FROM notifications WHERE user_id=? AND is_read=0', [req.session.userId]) || {}).c || 0;
  res.json({ notifications: notifs, unread });
});
app.put('/api/notifications/read', requireAuth, (req, res) => {
  dbRun('UPDATE notifications SET is_read=1 WHERE user_id=?', [req.session.userId]);
  res.json({ success: true });
});
app.put('/api/notifications/:id/read', requireAuth, (req, res) => {
  dbRun('UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?', [req.params.id, req.session.userId]);
  res.json({ success: true });
});

// ADMIN — Send broadcast notifications
app.post('/api/admin/notifications/send', requireRole('admin'), (req, res) => {
  try {
    const { title, message, type, target, institution_id, user_ids } = req.body;
    if (!title || !message) return res.status(400).json({ error: 'Title and message required' });
    const typeMap = { announcement:'info', emergency:'system', event:'event', system:'system', notice:'notice', counselling:'counselling' };
    const notifType = typeMap[type] || 'info';
    let recipients = [];
    if (target === 'all') {
      recipients = dbAll("SELECT id FROM users WHERE is_active=1 AND role!='admin'");
    } else if (target === 'students') {
      recipients = dbAll("SELECT id FROM users WHERE role='student' AND is_active=1");
    } else if (target === 'alumni') {
      recipients = dbAll("SELECT id FROM users WHERE role='alumni' AND is_active=1");
    } else if (target === 'institutions') {
      recipients = dbAll("SELECT id FROM users WHERE role='institution' AND is_active=1");
    } else if (target === 'institution' && institution_id) {
      recipients = dbAll("SELECT id FROM users WHERE institution_id=? AND is_active=1", [institution_id]);
    } else if (target === 'selected' && Array.isArray(user_ids)) {
      recipients = user_ids.map(id => ({ id }));
    }
    let sent = 0;
    recipients.forEach(u => {
      dbRun('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)', [u.id, title, message, notifType]);
      sent++;
    });
    dbRun('INSERT INTO activity_log (user_id,action,details) VALUES (?,?,?)',
      [req.session.userId, 'notification_sent', `"${title}" to ${target} (${sent} recipients)`]);
    res.json({ success: true, sent });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/notifications/history', requireRole('admin'), (req, res) => {
  const logs = dbAll(
    "SELECT al.details, al.created_at, u.full_name FROM activity_log al LEFT JOIN users u ON al.user_id=u.id WHERE al.action='notification_sent' ORDER BY al.created_at DESC LIMIT 50"
  );
  res.json(logs || []);
});

// FILE UPLOAD
app.post('/api/upload/:type', requireAuth, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  res.json({ success: true, path: `/uploads/${req.params.type}/${req.file.filename}` });
});

// ADMIN DASHBOARD
app.get('/api/admin/stats', requireRole('admin'), (req, res) => {
  const today = new Date().toISOString().split('T')[0];
  res.json({
    total_students: (dbGet('SELECT COUNT(*) as c FROM users WHERE role="student" AND is_active=1') || {}).c || 0,
    total_alumni: (dbGet('SELECT COUNT(*) as c FROM users WHERE role="alumni" AND is_active=1') || {}).c || 0,
    total_institutions: (dbGet('SELECT COUNT(*) as c FROM institutions WHERE is_active=1') || {}).c || 0,
    total_counsellors: (dbGet('SELECT COUNT(*) as c FROM users WHERE role="counsellor" AND is_active=1') || {}).c || 0,
    total_events: (dbGet('SELECT COUNT(*) as c FROM events WHERE is_active=1') || {}).c || 0,
    total_counselling: (dbGet('SELECT COUNT(*) as c FROM counselling_requests') || {}).c || 0,
    pending_counselling: (dbGet('SELECT COUNT(*) as c FROM counselling_requests WHERE status="pending"') || {}).c || 0,
    today_counselling: (dbGet('SELECT COUNT(*) as c FROM counselling_requests WHERE date(preferred_date)=?', [today]) || {}).c || 0,
    active_users: (dbGet('SELECT COUNT(*) as c FROM users WHERE is_active=1') || {}).c || 0,
    upcoming_events: (dbGet('SELECT COUNT(*) as c FROM events WHERE start_date >= date("now") AND is_active=1') || {}).c || 0,
    total_discussions: (dbGet('SELECT COUNT(*) as c FROM discussions WHERE is_active=1') || {}).c || 0,
    total_gallery: (dbGet('SELECT COUNT(*) as c FROM gallery WHERE is_active=1') || {}).c || 0,
    pending_gallery: (dbGet('SELECT COUNT(*) as c FROM gallery WHERE is_approved=0 AND is_active=1') || {}).c || 0,
    total_talents: (dbGet('SELECT COUNT(*) as c FROM talents WHERE is_active=1') || {}).c || 0,
    pending_talents: (dbGet('SELECT COUNT(*) as c FROM talents WHERE is_approved=0 AND is_active=1') || {}).c || 0,
    total_notices: (dbGet('SELECT COUNT(*) as c FROM notices WHERE is_active=1') || {}).c || 0,
    total_registrations: (dbGet('SELECT COUNT(*) as c FROM event_registrations WHERE status="registered"') || {}).c || 0,
    mentors_available: (dbGet('SELECT COUNT(*) as c FROM alumni_profiles WHERE available_for_mentorship=1') || {}).c || 0,
    counselling_by_type: dbAll('SELECT request_type, COUNT(*) as count FROM counselling_requests GROUP BY request_type'),
    students_by_inst_type: dbAll("SELECT COALESCE(i.type,'unassigned') as type, COUNT(*) as count FROM users u LEFT JOIN institutions i ON u.institution_id=i.id WHERE u.role='student' GROUP BY i.type"),
  });
});
app.get('/api/admin/users', requireRole('admin'), (req, res) => {
  const { role, institution_id, search } = req.query;
  let q = 'SELECT u.id,u.uuid,u.email,u.full_name,u.role,u.phone,u.institution_id,u.class_info,u.gender,u.is_active,u.created_at,i.name as institution_name FROM users u LEFT JOIN institutions i ON u.institution_id=i.id WHERE 1=1';
  const p = [];
  if (role) { q += ' AND u.role=?'; p.push(role); }
  if (institution_id) { q += ' AND u.institution_id=?'; p.push(institution_id); }
  if (search) { q += ' AND (u.full_name LIKE ? OR u.email LIKE ?)'; p.push(`%${search}%`, `%${search}%`); }
  q += ' ORDER BY u.created_at DESC LIMIT 100';
  res.json(dbAll(q, p));
});
app.put('/api/admin/users/:id/toggle', requireRole('admin'), (req, res) => {
  const user = dbGet('SELECT is_active FROM users WHERE id=?', [req.params.id]);
  dbRun('UPDATE users SET is_active=? WHERE id=?', [user.is_active ? 0 : 1, req.params.id]);
  res.json({ success: true });
});
app.put('/api/admin/users/:id/role', requireRole('admin'), (req, res) => {
  const { role } = req.body;
  const allowed = ['student', 'counsellor', 'institution', 'alumni'];
  if (!allowed.includes(role)) return res.status(400).json({ error: 'Invalid role' });
  const user = dbGet('SELECT id FROM users WHERE id=?', [req.params.id]);
  if (!user) return res.status(404).json({ error: 'User not found' });
  dbRun('UPDATE users SET role=?,updated_at=CURRENT_TIMESTAMP WHERE id=?', [role, req.params.id]);
  dbRun('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)', [req.params.id, 'Role Updated', `Your account role has been changed to ${role}.`, 'system']);
  dbRun('INSERT INTO activity_log (user_id,action,details) VALUES (?,?,?)', [req.session.userId, 'role_change', `User ${req.params.id} → ${role}`]);
  res.json({ success: true });
});
app.get('/api/admin/activity', requireRole('admin'), (req, res) => {
  res.json(dbAll('SELECT al.*, u.full_name, u.role FROM activity_log al LEFT JOIN users u ON al.user_id=u.id ORDER BY al.created_at DESC LIMIT 100'));
});
app.get('/api/admin/institutions-data', requireRole('admin'), (req, res) => {
  const showAll = req.query.all === '1';
  const where = showAll ? '1=1' : 'i.is_active=1';
  res.json(dbAll(`SELECT i.*, (SELECT COUNT(*) FROM users WHERE institution_id=i.id AND role='student') as student_count, (SELECT COUNT(*) FROM events WHERE institution_id=i.id AND is_active=1) as event_count, (SELECT COUNT(*) FROM notices WHERE institution_id=i.id AND is_active=1) as notice_count FROM institutions i WHERE ${where} ORDER BY i.name`));
});
app.delete('/api/institutions/:id', requireRole('admin'), (req, res) => {
  dbRun('UPDATE institutions SET is_active=0 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});
app.put('/api/institutions/:id/toggle', requireRole('admin'), (req, res) => {
  const inst = dbGet('SELECT is_active FROM institutions WHERE id=?', [req.params.id]);
  if (!inst) return res.status(404).json({ error: 'Not found' });
  dbRun('UPDATE institutions SET is_active=? WHERE id=?', [inst.is_active ? 0 : 1, req.params.id]);
  res.json({ success: true });
});

// COUNSELLOR MANAGEMENT
app.get('/api/admin/counsellors', requireRole('admin','counsellor'), (req, res) => {
  res.json(dbAll(`SELECT u.id,u.email,u.full_name,u.phone,u.bio,u.is_active,u.is_verified,u.created_at,i.name as institution_name,u.institution_id FROM users u LEFT JOIN institutions i ON u.institution_id=i.id WHERE u.role='counsellor' ORDER BY u.created_at DESC`));
});
app.post('/api/admin/counsellors', requireRole('admin'), (req, res) => {
  const { full_name, email, phone, qualification, institution_id } = req.body;
  if (!full_name || !email) return res.status(400).json({ error: 'Name and email required' });
  const existing = dbGet('SELECT id FROM users WHERE email=?', [email]);
  if (existing) return res.status(409).json({ error: 'Email already registered' });
  const hash = bcrypt.hashSync('counsellor123', 10);
  const r = dbRun('INSERT INTO users (uuid,email,password,full_name,role,phone,institution_id,bio,must_change_password) VALUES (?,?,?,?,?,?,?,?,1)',
    [uuidv4(), email, hash, full_name, 'counsellor', phone||null, institution_id||null, qualification||null]);
  dbRun('INSERT INTO activity_log (user_id,action,details) VALUES (?,?,?)', [req.session.userId, 'add_counsellor', `Added counsellor: ${full_name}`]);
  res.json({ success: true, id: r.lastInsertRowid, temp_password: 'counsellor123' });
});
app.put('/api/admin/counsellors/:id', requireRole('admin'), (req, res) => {
  const { full_name, phone, qualification, institution_id } = req.body;
  dbRun('UPDATE users SET full_name=COALESCE(?,full_name),phone=COALESCE(?,phone),bio=COALESCE(?,bio),institution_id=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND role="counsellor"',
    [full_name, phone, qualification, institution_id||null, req.params.id]);
  res.json({ success: true });
});

// ALUMNI VERIFY / BLOCK
app.put('/api/admin/users/:id/verify', requireRole('admin'), (req, res) => {
  dbRun('UPDATE users SET is_verified=1,updated_at=CURRENT_TIMESTAMP WHERE id=?', [req.params.id]);
  dbRun('INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)', [req.params.id, 'Account Verified', 'Your account has been verified by the district admin.', 'system']);
  res.json({ success: true });
});
app.delete('/api/admin/users/:id', requireRole('admin'), (req, res) => {
  dbRun('UPDATE users SET is_active=0,updated_at=CURRENT_TIMESTAMP WHERE id=?', [req.params.id]);
  res.json({ success: true });
});

// EDIT EVENT
app.put('/api/events/:id', requireRole('admin','institution','counsellor'), (req, res) => {
  const { title, description, event_type, venue, start_date, end_date, registration_deadline, max_participants, is_district_level } = req.body;
  dbRun('UPDATE events SET title=COALESCE(?,title),description=COALESCE(?,description),event_type=COALESCE(?,event_type),venue=COALESCE(?,venue),start_date=COALESCE(?,start_date),end_date=COALESCE(?,end_date),registration_deadline=COALESCE(?,registration_deadline),max_participants=COALESCE(?,max_participants),is_district_level=COALESCE(?,is_district_level) WHERE id=?',
    [title, description, event_type, venue, start_date, end_date, registration_deadline, max_participants||null, is_district_level!=null?is_district_level:null, req.params.id]);
  res.json({ success: true });
});
app.delete('/api/events/:id', requireRole('admin','institution','counsellor'), (req, res) => {
  if (req.session.role === 'institution') {
    const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
    const ev = dbGet('SELECT institution_id FROM events WHERE id=?', [req.params.id]);
    if (!ev || !u || ev.institution_id !== u.institution_id) return res.status(403).json({ error: 'Not your event' });
  }
  dbRun('UPDATE events SET is_active=0 WHERE id=?', [req.params.id]);
  res.json({ success: true });
});

// INSTITUTION STUDENT MANAGEMENT
app.post('/api/institution/students', requireRole('institution'), (req, res) => {
  const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
  if (!u || !u.institution_id) return res.status(403).json({ error: 'No institution linked' });
  const { full_name, email, phone, class_info, gender, dob } = req.body;
  if (!full_name || !email) return res.status(400).json({ error: 'Name and email required' });
  const existing = dbGet('SELECT id FROM users WHERE email=?', [email]);
  if (existing) return res.status(409).json({ error: 'Email already registered' });
  const hash = bcrypt.hashSync('student123', 10);
  const r = dbRun('INSERT INTO users (uuid,email,password,full_name,role,phone,institution_id,class_info,gender,dob,must_change_password) VALUES (?,?,?,?,?,?,?,?,?,?,1)',
    [uuidv4(), email, hash, full_name, 'student', phone||null, u.institution_id, class_info||null, gender||null, dob||null]);
  dbRun('INSERT INTO activity_log (user_id,action,details) VALUES (?,?,?)', [req.session.userId, 'add_student', `Added: ${full_name}`]);
  res.json({ success: true, id: r.lastInsertRowid, temp_password: 'student123' });
});
app.put('/api/institution/students/:id', requireRole('institution'), (req, res) => {
  const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
  if (!u || !u.institution_id) return res.status(403).json({ error: 'No institution linked' });
  const s = dbGet('SELECT id FROM users WHERE id=? AND institution_id=? AND role="student"', [req.params.id, u.institution_id]);
  if (!s) return res.status(403).json({ error: 'Student not in your institution' });
  const { full_name, phone, class_info, gender, dob } = req.body;
  dbRun('UPDATE users SET full_name=COALESCE(?,full_name),phone=COALESCE(?,phone),class_info=COALESCE(?,class_info),gender=COALESCE(?,gender),dob=COALESCE(?,dob),updated_at=CURRENT_TIMESTAMP WHERE id=?',
    [full_name||null, phone||null, class_info||null, gender||null, dob||null, req.params.id]);
  res.json({ success: true });
});
app.delete('/api/institution/students/:id', requireRole('institution'), (req, res) => {
  const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
  if (!u || !u.institution_id) return res.status(403).json({ error: 'No institution linked' });
  const s = dbGet('SELECT id FROM users WHERE id=? AND institution_id=? AND role="student"', [req.params.id, u.institution_id]);
  if (!s) return res.status(403).json({ error: 'Student not in your institution' });
  dbRun('UPDATE users SET is_active=0,updated_at=CURRENT_TIMESTAMP WHERE id=?', [req.params.id]);
  res.json({ success: true });
});
app.put('/api/institution/students/:id/photo', requireRole('institution'), upload.single('photo'), (req, res) => {
  const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
  if (!u || !u.institution_id) return res.status(403).json({ error: 'No institution linked' });
  const s = dbGet('SELECT id FROM users WHERE id=? AND institution_id=? AND role="student"', [req.params.id, u.institution_id]);
  if (!s) return res.status(403).json({ error: 'Student not in your institution' });
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const filePath = `/uploads/avatars/${req.file.filename}`;
  dbRun('UPDATE users SET avatar=? WHERE id=?', [filePath, req.params.id]);
  res.json({ success: true, path: filePath });
});

// EVENT ATTENDANCE
app.put('/api/events/:id/registrations/:userId/attend', requireRole('institution','admin'), (req, res) => {
  dbRun('UPDATE event_registrations SET status="attended" WHERE event_id=? AND user_id=?', [req.params.id, req.params.userId]);
  res.json({ success: true });
});
app.get('/api/events/:id/registrations', requireRole('institution','admin','counsellor'), (req, res) => {
  res.json(dbAll('SELECT er.*,u.full_name,u.email,u.class_info FROM event_registrations er JOIN users u ON er.user_id=u.id WHERE er.event_id=? ORDER BY er.registered_at ASC', [req.params.id]));
});

// INSTITUTION COUNSELLING VIEW
app.get('/api/institution/counselling', requireRole('institution'), (req, res) => {
  const u = dbGet('SELECT institution_id FROM users WHERE id=?', [req.session.userId]);
  if (!u || !u.institution_id) return res.status(403).json({ error: 'No institution linked' });
  res.json(dbAll(`SELECT cr.*,u.full_name as student_name,u.email as student_email,c.full_name as counsellor_name FROM counselling_requests cr JOIN users u ON cr.student_id=u.id LEFT JOIN users c ON cr.counsellor_id=c.id WHERE u.institution_id=? ORDER BY cr.created_at DESC`, [u.institution_id]));
});

// PORTAL SETTINGS
app.get('/api/admin/settings', requireRole('admin'), (req, res) => {
  const rows = dbAll('SELECT key, value FROM portal_settings');
  const s = {};
  rows.forEach(r => { s[r.key] = r.value; });
  res.json(s);
});
app.put('/api/admin/settings', requireRole('admin'), (req, res) => {
  Object.entries(req.body).forEach(([key, value]) => {
    dbRun('INSERT OR REPLACE INTO portal_settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)', [key, value||null]);
  });
  res.json({ success: true });
});

// REPORTS
app.get('/api/admin/reports/students', requireRole('admin'), (req, res) => {
  res.json(dbAll(`SELECT u.full_name,u.email,u.phone,u.gender,u.class_info,u.is_active,u.created_at,i.name as institution,i.type as inst_type FROM users u LEFT JOIN institutions i ON u.institution_id=i.id WHERE u.role='student' ORDER BY u.created_at DESC`));
});
app.get('/api/admin/reports/institutions', requireRole('admin'), (req, res) => {
  res.json(dbAll(`SELECT i.name,i.type,i.code,i.address,i.principal_name,i.contact_phone,i.contact_email,i.is_active,COUNT(DISTINCT u.id) as student_count,COUNT(DISTINCT e.id) as event_count FROM institutions i LEFT JOIN users u ON u.institution_id=i.id AND u.role='student' LEFT JOIN events e ON e.institution_id=i.id GROUP BY i.id ORDER BY i.name`));
});
app.get('/api/admin/reports/counselling', requireRole('admin'), (req, res) => {
  res.json(dbAll(`SELECT cr.id,cr.request_type,cr.status,cr.preferred_date,cr.preferred_time,cr.created_at,COALESCE(u.full_name,cr.guest_name,'Anonymous') as student,u.email as student_email,c.full_name as counsellor,i.name as institution FROM counselling_requests cr LEFT JOIN users u ON cr.student_id=u.id LEFT JOIN users c ON cr.counsellor_id=c.id LEFT JOIN institutions i ON u.institution_id=i.id ORDER BY cr.created_at DESC`));
});
app.get('/api/admin/reports/events', requireRole('admin'), (req, res) => {
  res.json(dbAll(`SELECT e.title,e.event_type,e.venue,e.start_date,e.end_date,e.is_district_level,u.full_name as organizer,COUNT(er.id) as registrations FROM events e LEFT JOIN users u ON e.organizer_id=u.id LEFT JOIN event_registrations er ON er.event_id=e.id GROUP BY e.id ORDER BY e.start_date DESC`));
});
app.get('/api/admin/reports/alumni', requireRole('admin'), (req, res) => {
  res.json(dbAll(`SELECT u.full_name,u.email,u.phone,ap.graduation_year,i.name as institution,ap.current_occupation,ap.company,ap.expertise,ap.available_for_mentorship,ap.linkedin FROM users u LEFT JOIN alumni_profiles ap ON ap.user_id=u.id LEFT JOIN institutions i ON ap.institution_id=i.id WHERE u.role='alumni' ORDER BY u.created_at DESC`));
});

// ADMIN — Change own password
app.post('/api/admin/change-password', requireRole('admin','counsellor'), (req, res) => {
  try {
    const { current_password, new_password } = req.body;
    if (!current_password || !new_password) return res.status(400).json({ error: 'Both fields required' });
    if (new_password.length < 8) return res.status(400).json({ error: 'New password must be at least 8 characters' });
    const user = dbGet('SELECT * FROM users WHERE id=?', [req.session.userId]);
    if (!user || !bcrypt.compareSync(current_password, user.password)) return res.status(401).json({ error: 'Current password is incorrect' });
    const hash = bcrypt.hashSync(new_password, 10);
    dbRun('UPDATE users SET password=? WHERE id=?', [hash, req.session.userId]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ADMIN — Backup (serve the DB file)
app.get('/api/admin/backup', requireRole('admin'), (req, res) => {
  const backupFile = path.join(__dirname, 'portal.db');
  if (!fs.existsSync(backupFile)) return res.status(404).json({ error: 'Database file not found' });
  res.download(backupFile, 'dyedc_backup_'+new Date().toISOString().split('T')[0]+'.db');
});

// Error handler — keeps CORS rejections (and any other thrown error) as clean JSON
// instead of leaking a stack trace to the client.
app.use((err, req, res, next) => {
  if (err && err.message === 'Not allowed by CORS') return res.status(403).json({ error: 'Origin not allowed' });
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

// START
initDb().then(() => {
  app.listen(PORT, () => {
    console.log(`\n  DYEDC Anantnag Portal running at http://localhost:${PORT}`);
    console.log(`  Admin Dashboard: http://localhost:${PORT}/admin`);
    console.log(`  Default admin login: admin@dyedc-anantnag.gov.in / admin123\n`);
  });
}).catch(err => {
  console.error('Failed to initialize database:', err);
  process.exit(1);
});
