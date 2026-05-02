// server.js — Sunrise Medical Clinic Backend

const express  = require('express');
const Database = require('better-sqlite3');
const bcrypt   = require('bcryptjs');
const session  = require('express-session');
const cors     = require('cors');
require('dotenv').config();

const app = express();

// ═══════════════════════════════════════════════
//  DATABASE — creates clinic.db file automatically
// ═══════════════════════════════════════════════
const db = new Database('clinic.db');

db.exec(`
  CREATE TABLE IF NOT EXISTS patients (
    patient_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT NOT NULL,
    gender        TEXT NOT NULL,
    date_of_birth TEXT NOT NULL,
    phone         TEXT UNIQUE NOT NULL,
    email         TEXT UNIQUE NOT NULL,
    password      TEXT NOT NULL,
    created_at    TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS doctors (
    doctor_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name      TEXT NOT NULL,
    specialization TEXT,
    phone          TEXT,
    email          TEXT UNIQUE NOT NULL,
    password       TEXT NOT NULL,
    created_at     TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS appointments (
    appointment_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id       INTEGER NOT NULL,
    doctor_id        INTEGER NOT NULL,
    appointment_date TEXT NOT NULL,
    appointment_time TEXT NOT NULL,
    reason           TEXT,
    status           TEXT DEFAULT 'Pending',
    created_at       TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id),
    FOREIGN KEY (doctor_id)  REFERENCES doctors(doctor_id)
  );
  CREATE TABLE IF NOT EXISTS medical_records (
    record_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id     INTEGER NOT NULL,
    doctor_id      INTEGER NOT NULL,
    appointment_id INTEGER,
    diagnosis      TEXT,
    prescription   TEXT,
    notes          TEXT,
    record_date    TEXT DEFAULT (date('now')),
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id),
    FOREIGN KEY (doctor_id)  REFERENCES doctors(doctor_id)
  );
  CREATE TABLE IF NOT EXISTS lab_tests (
    test_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id     INTEGER NOT NULL,
    doctor_id      INTEGER NOT NULL,
    test_name      TEXT NOT NULL,
    test_result    TEXT,
    status         TEXT DEFAULT 'Pending',
    requested_date TEXT DEFAULT (date('now')),
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id),
    FOREIGN KEY (doctor_id)  REFERENCES doctors(doctor_id)
  );
  CREATE TABLE IF NOT EXISTS payments (
    payment_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id     INTEGER NOT NULL,
    appointment_id INTEGER,
    amount         REAL NOT NULL,
    payment_method TEXT DEFAULT 'Cash',
    payment_date   TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (patient_id)     REFERENCES patients(patient_id),
    FOREIGN KEY (appointment_id) REFERENCES appointments(appointment_id)
  );
`);

// Add sample doctor if none exists
const doctorExists = db.prepare(
  'SELECT * FROM doctors WHERE email = ?'
).get('kamau@sunrise.co.ke');

if (!doctorExists) {
  const hashed = bcrypt.hashSync('doctor123', 10);
  db.prepare(`
    INSERT INTO doctors (full_name, specialization, phone, email, password)
    VALUES (?, ?, ?, ?, ?)
  `).run('Dr. James Kamau', 'General Medicine', '+254711000001', 'kamau@sunrise.co.ke', hashed);
  console.log('✅ Sample doctor created');
  console.log('   Email: kamau@sunrise.co.ke');
  console.log('   Password: doctor123');
}

console.log('✅ Database ready — clinic.db');

// ═══════════════════════════════════════════════
//  MIDDLEWARE
// ═══════════════════════════════════════════════
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 }
}));

// ═══════════════════════════════════════════════
//  ROUTE 1 — REGISTER
// ═══════════════════════════════════════════════
app.post('/api/register', async (req, res) => {
  const { fullname, gender, dob, phone, email, password } = req.body;

  if (!fullname || !gender || !dob || !phone || !email || !password) {
    return res.status(400).json({
      success: false, message: 'All fields are required.'
    });
  }
  if (password.length < 6) {
    return res.status(400).json({
      success: false, message: 'Password must be at least 6 characters.'
    });
  }

  try {
    const existing = db.prepare(
      'SELECT * FROM patients WHERE email = ?'
    ).get(email);

    if (existing) {
      return res.status(409).json({
        success: false, message: 'An account with that email already exists.'
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    db.prepare(`
      INSERT INTO patients (full_name, gender, date_of_birth, phone, email, password)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(fullname, gender, dob, phone, email, hashedPassword);

    res.json({
      success: true,
      message: 'Registration successful! Redirecting to login...'
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      success: false, message: 'Registration failed. Please try again.'
    });
  }
});

// ═══════════════════════════════════════════════
//  ROUTE 2 — LOGIN
// ═══════════════════════════════════════════════
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({
      success: false, message: 'Email and password are required.'
    });
  }

  try {
    const patient = db.prepare(
      'SELECT * FROM patients WHERE email = ?'
    ).get(email);

    if (!patient) {
      return res.status(404).json({
        success: false,
        message: 'No account found with that email. Please register first.'
      });
    }

    const passwordMatch = await bcrypt.compare(password, patient.password);
    if (!passwordMatch) {
      return res.status(401).json({
        success: false, message: 'Incorrect password. Please try again.'
      });
    }

    req.session.patientId   = patient.patient_id;
    req.session.patientName = patient.full_name;

    res.json({
      success:  true,
      message:  `Welcome back, ${patient.full_name}!`,
      redirect: '/dashboard.html'
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      success: false, message: 'Login failed. Please try again.'
    });
  }
});

// ═══════════════════════════════════════════════
//  ROUTE 3 — LOGOUT
// ═══════════════════════════════════════════════
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ success: true, message: 'Logged out successfully.' });
  });
});

// ═══════════════════════════════════════════════
//  ROUTE 4 — GET APPOINTMENTS
// ═══════════════════════════════════════════════
app.get('/api/appointments', (req, res) => {
  try {
    const appointments = db.prepare(`
      SELECT
        a.appointment_id,
        p.full_name      AS patient_name,
        d.full_name      AS doctor_name,
        a.appointment_date,
        a.appointment_time,
        a.reason,
        a.status
      FROM appointments a
      JOIN patients p ON a.patient_id = p.patient_id
      JOIN doctors  d ON a.doctor_id  = d.doctor_id
      ORDER BY a.appointment_date ASC, a.appointment_time ASC
    `).all();

    res.json({ success: true, data: appointments });
  } catch (error) {
    res.status(500).json({
      success: false, message: 'Failed to fetch appointments.'
    });
  }
});

// ═══════════════════════════════════════════════
//  ROUTE 5 — BOOK APPOINTMENT
// ═══════════════════════════════════════════════
app.post('/api/appointments', (req, res) => {
  const { patient_id, doctor_id, appointment_date, appointment_time, reason } = req.body;

  if (!patient_id || !doctor_id || !appointment_date || !appointment_time) {
    return res.status(400).json({
      success: false, message: 'All appointment fields are required.'
    });
  }

  try {
    db.prepare(`
      INSERT INTO appointments
        (patient_id, doctor_id, appointment_date, appointment_time, reason)
      VALUES (?, ?, ?, ?, ?)
    `).run(patient_id, doctor_id, appointment_date, appointment_time, reason);

    res.json({ success: true, message: 'Appointment booked successfully!' });
  } catch (error) {
    res.status(500).json({
      success: false, message: 'Failed to book appointment.'
    });
  }
});

// ═══════════════════════════════════════════════
//  ROUTE 6 — GET ALL PATIENTS
// ═══════════════════════════════════════════════
app.get('/api/patients', (req, res) => {
  try {
    const patients = db.prepare(`
      SELECT patient_id, full_name, gender, phone, email, created_at
      FROM patients
    `).all();
    res.json({ success: true, data: patients });
  } catch (error) {
    res.status(500).json({
      success: false, message: 'Failed to fetch patients.'
    });
  }
});

// ═══════════════════════════════════════════════
//  START SERVER
// ═══════════════════════════════════════════════
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`\n🚀 Server running → http://localhost:${PORT}`);
  console.log(`   Open that link in your browser\n`);
});