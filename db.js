// ============================================================
// MANASA – SQLite Database Layer (sql.js)
// ============================================================
// • SQLite runs via WebAssembly (sql.js) — no server needed.
// • DB is persisted to localStorage as a base64 binary blob.
// • All passwords (user + DB viewer) are hashed with SHA-256
//   using the native Web Crypto API — never stored in plain text.
// ============================================================

const DB_KEY = 'manasa_sqlite_db';

let _db  = null;   // sql.js Database instance
let _SQL = null;   // sql.js module
let _dbViewerHash = null; // cached hash of DB viewer password

// ─────────────────────────────────────────────────────────────
// SHA-256 via Web Crypto API — returns lowercase hex string
// ─────────────────────────────────────────────────────────────
async function sha256(text) {
  const encoder = new TextEncoder();
  const data    = encoder.encode(text);
  const hashBuf = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuf))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

// ─────────────────────────────────────────────────────────────
// DB Viewer password verification
// The admin password hash is stored in localStorage under
// 'manasa_admin_hash'. On first run (no hash stored), the
// first password entered becomes the admin password.
// To reset: clear localStorage key 'manasa_admin_hash'.
// ─────────────────────────────────────────────────────────────
async function verifyDBPassword(inputPassword) {
  const storedHash = localStorage.getItem('manasa_admin_hash');
  const inputHash  = await sha256(inputPassword);

  if (!storedHash) {
    // First-time setup: the entered password becomes the admin password
    localStorage.setItem('manasa_admin_hash', inputHash);
    return true;
  }

  return inputHash === storedHash;
}

// ─────────────────────────────────────────────────────────────
// Convert Uint8Array → base64 safely (chunked — avoids
// "Maximum call stack size exceeded" on large arrays)
// ─────────────────────────────────────────────────────────────
function uint8ToBase64(u8) {
  let binary = '';
  const chunkSize = 8192;
  for (let i = 0; i < u8.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, u8.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

// ─────────────────────────────────────────────────────────────
// Initialise sql.js + restore or create the SQLite database
// ─────────────────────────────────────────────────────────────
async function initDB() {
  if (_db) return _db;

  _SQL = await initSqlJs({
    locateFile: file =>
      `https://cdnjs.cloudflare.com/ajax/libs/sql.js/1.10.2/${file}`
  });

  const saved = localStorage.getItem(DB_KEY);
  if (saved) {
    try {
      const buf = Uint8Array.from(atob(saved), c => c.charCodeAt(0));
      _db = new _SQL.Database(buf);
    } catch (e) {
      // Corrupt blob — start fresh
      console.warn('MANASA DB: corrupt blob, resetting.', e);
      localStorage.removeItem(DB_KEY);
      _db = new _SQL.Database();
    }
  } else {
    _db = new _SQL.Database();
  }

  _createSchema();
  return _db;
}

// ─────────────────────────────────────────────────────────────
// Persist in-memory SQLite → localStorage
// ─────────────────────────────────────────────────────────────
function persistDB() {
  const data = _db.export();          // Uint8Array
  const b64  = uint8ToBase64(data);   // safe chunked base64
  localStorage.setItem(DB_KEY, b64);
}

// ─────────────────────────────────────────────────────────────
// Create users table (runs only once; IF NOT EXISTS is safe)
// ─────────────────────────────────────────────────────────────
function _createSchema() {
  _db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      first_name TEXT    NOT NULL,
      last_name  TEXT    DEFAULT '',
      email      TEXT    NOT NULL UNIQUE,
      phone      TEXT    DEFAULT '',
      password   TEXT    NOT NULL,
      provider   TEXT    DEFAULT 'email',
      joined_at  TEXT    NOT NULL
    );
  `);
  _db.run(`
    CREATE TABLE IF NOT EXISTS bookings (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      order_id    TEXT    NOT NULL UNIQUE,
      user_name   TEXT    NOT NULL,
      user_email  TEXT    NOT NULL,
      user_phone  TEXT    DEFAULT '',
      event_id    INTEGER NOT NULL,
      event_title TEXT    NOT NULL,
      event_date  TEXT    NOT NULL,
      event_time  TEXT    DEFAULT '',
      event_venue TEXT    DEFAULT '',
      tickets     INTEGER NOT NULL DEFAULT 1,
      unit_price  REAL    NOT NULL DEFAULT 0,
      total_price REAL    NOT NULL DEFAULT 0,
      status      TEXT    NOT NULL DEFAULT 'confirmed',
      booked_at   TEXT    NOT NULL
    );
  `);
  persistDB();
}

// ─────────────────────────────────────────────────────────────
// REGISTER — inserts a new user, returns { success, user/error }
// ─────────────────────────────────────────────────────────────
async function dbRegister({ firstName, lastName, email, phone, password }) {
  try {
    // Duplicate-email check
    const check = _db.exec(
      'SELECT id FROM users WHERE email = ? LIMIT 1',
      [email.toLowerCase().trim()]
    );
    if (check.length && check[0].values.length) {
      return { success: false, error: 'An account with this email already exists.' };
    }

    const hashedPwd = await sha256(password); // SHA-256 — never plain text

    _db.run(
      `INSERT INTO users
         (first_name, last_name, email, phone, password, provider, joined_at)
       VALUES (?, ?, ?, ?, ?, 'email', ?)`,
      [
        firstName.trim(),
        (lastName  || '').trim(),
        email.toLowerCase().trim(),
        (phone     || '').trim(),
        hashedPwd,
        new Date().toISOString()
      ]
    );
    persistDB();

    const user = _getUserByEmail(email);
    return { success: true, user };
  } catch (err) {
    return { success: false, error: err.message };
  }
}

// ─────────────────────────────────────────────────────────────
// LOGIN — validates credentials, returns { success, user/error }
// ─────────────────────────────────────────────────────────────
async function dbLogin({ email, password }) {
  try {
    const hashedPwd = await sha256(password);

    const result = _db.exec(
      `SELECT id, first_name, last_name, email, phone, provider, joined_at
       FROM users
       WHERE email = ? AND password = ?
       LIMIT 1`,
      [email.toLowerCase().trim(), hashedPwd]
    );

    if (!result.length || !result[0].values.length) {
      return { success: false, error: 'Invalid email or password.' };
    }

    const [id, fn, ln, em, ph, prov, jat] = result[0].values[0];
    return {
      success: true,
      user: {
        id,
        name:      [fn, ln].filter(Boolean).join(' '),
        email:     em,
        phone:     ph,
        provider:  prov,
        joined_at: jat
      }
    };
  } catch (err) {
    return { success: false, error: err.message };
  }
}

// ─────────────────────────────────────────────────────────────
// SOCIAL LOGIN — upsert (create if new), returns { success, user }
// ─────────────────────────────────────────────────────────────
async function dbSocialLogin({ name, email, provider }) {
  try {
    const existing = _db.exec(
      'SELECT id FROM users WHERE email = ? LIMIT 1',
      [email.toLowerCase()]
    );

    if (!existing.length || !existing[0].values.length) {
      const parts = (name || 'Demo User').split(' ');
      _db.run(
        `INSERT INTO users
           (first_name, last_name, email, phone, password, provider, joined_at)
         VALUES (?, ?, ?, '', 'social', ?, ?)`,
        [
          parts[0],
          parts.slice(1).join(' '),
          email.toLowerCase(),
          provider,
          new Date().toISOString()
        ]
      );
      persistDB();
    }

    const user = _getUserByEmail(email);
    return { success: true, user };
  } catch (err) {
    return { success: false, error: err.message };
  }
}

// ─────────────────────────────────────────────────────────────
// Internal: get a single user row by email
// ─────────────────────────────────────────────────────────────
function _getUserByEmail(email) {
  const result = _db.exec(
    `SELECT id, first_name, last_name, email, phone, provider, joined_at
     FROM users WHERE email = ? LIMIT 1`,
    [email.toLowerCase().trim()]
  );
  if (!result.length || !result[0].values.length) return null;
  const [id, fn, ln, em, ph, prov, jat] = result[0].values[0];
  return {
    id,
    name:      [fn, ln].filter(Boolean).join(' '),
    email:     em,
    phone:     ph,
    provider:  prov,
    joined_at: jat
  };
}

// ─────────────────────────────────────────────────────────────
// GET ALL USERS — for DB Viewer (password-gated in login.html)
// ─────────────────────────────────────────────────────────────
function dbGetAllUsers() {
  try {
    const result = _db.exec(
      `SELECT id, first_name, last_name, email, phone, password, provider, joined_at
       FROM users ORDER BY id DESC`
    );
    if (!result.length) return [];
    const cols = result[0].columns;
    return result[0].values.map(row => {
      const obj = {};
      cols.forEach((c, i) => { obj[c] = row[i]; });
      return obj;
    });
  } catch {
    return [];
  }
}

// ─────────────────────────────────────────────────────────────
// CREATE BOOKINGS TABLE (called from _createSchema extension)
// ─────────────────────────────────────────────────────────────
function _ensureBookingsTable() {
  _db.run(`
    CREATE TABLE IF NOT EXISTS bookings (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      order_id    TEXT    NOT NULL UNIQUE,
      user_name   TEXT    NOT NULL,
      user_email  TEXT    NOT NULL,
      user_phone  TEXT    DEFAULT '',
      event_id    INTEGER NOT NULL,
      event_title TEXT    NOT NULL,
      event_date  TEXT    NOT NULL,
      event_time  TEXT    DEFAULT '',
      event_venue TEXT    DEFAULT '',
      tickets     INTEGER NOT NULL DEFAULT 1,
      unit_price  REAL    NOT NULL DEFAULT 0,
      total_price REAL    NOT NULL DEFAULT 0,
      status      TEXT    NOT NULL DEFAULT 'confirmed',
      booked_at   TEXT    NOT NULL
    );
  `);
}

// ─────────────────────────────────────────────────────────────
// CREATE BOOKING — inserts a booking order, returns { success, orderId/error }
// ─────────────────────────────────────────────────────────────
function dbCreateBooking({ userName, userEmail, userPhone, eventId, eventTitle, eventDate, eventTime, eventVenue, tickets, unitPrice, totalPrice }) {
  try {
    _ensureBookingsTable();
    var orderId = 'MNS-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
    _db.run(
      `INSERT INTO bookings
         (order_id, user_name, user_email, user_phone, event_id, event_title,
          event_date, event_time, event_venue, tickets, unit_price, total_price, status, booked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'confirmed', ?)`,
      [
        orderId,
        userName,
        userEmail.toLowerCase().trim(),
        (userPhone || '').trim(),
        eventId,
        eventTitle,
        eventDate,
        (eventTime  || ''),
        (eventVenue || ''),
        tickets,
        unitPrice,
        totalPrice,
        new Date().toISOString()
      ]
    );
    persistDB();
    return { success: true, orderId: orderId };
  } catch (err) {
    return { success: false, error: err.message };
  }
}

// ─────────────────────────────────────────────────────────────
// GET ALL BOOKINGS — for Admin DB Viewer
// ─────────────────────────────────────────────────────────────
function dbGetAllBookings() {
  try {
    _ensureBookingsTable();
    var result = _db.exec(
      `SELECT id, order_id, user_name, user_email, user_phone,
              event_title, event_date, tickets, total_price, status, booked_at
       FROM bookings ORDER BY id DESC`
    );
    if (!result.length) return [];
    var cols = result[0].columns;
    return result[0].values.map(function(row) {
      var obj = {};
      cols.forEach(function(c, i) { obj[c] = row[i]; });
      return obj;
    });
  } catch(e) {
    return [];
  }
}

// ─────────────────────────────────────────────────────────────
// CLEAR BOOKINGS — admin action
// ─────────────────────────────────────────────────────────────
function dbClearBookings() {
  try {
    _ensureBookingsTable();
    _db.run('DELETE FROM bookings');
    persistDB();
  } catch(e) {}
}
