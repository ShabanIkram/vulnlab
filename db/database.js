// ============================================================
// db/database.js — sql.js (pure JS SQLite, no native build)
// ============================================================

const initSqlJs = require('sql.js');
const path = require('path');
const fs = require('fs');

const dbPath = path.join(__dirname, 'vulnlab.db');

// We export a promise that resolves to a db-like sync interface
let _db = null;
let _ready = false;

// Create a synchronous wrapper around sql.js
class SyncDB {
  constructor(sqlJsDb) {
    this._db = sqlJsDb;
  }

  exec(sql) {
    this._db.run(sql);
    this._save();
  }

  pragma(s) { /* no-op for sql.js */ }

  prepare(sql) {
    const self = this;
    return {
      run(...params) {
        self._db.run(sql, params);
        self._save();
        return { changes: 1 };
      },
      get(...params) {
        const stmt = self._db.prepare(sql);
        stmt.bind(params);
        if (stmt.step()) {
          const row = stmt.getAsObject();
          stmt.free();
          return row;
        }
        stmt.free();
        return undefined;
      },
      all(...params) {
        const results = [];
        const stmt = self._db.prepare(sql);
        stmt.bind(params);
        while (stmt.step()) {
          results.push(stmt.getAsObject());
        }
        stmt.free();
        return results;
      }
    };
  }

  // Dynamic SQL (no params) — for SQL injection demos
  prepareRaw(sql) {
    const self = this;
    return {
      get() {
        try {
          const results = self._db.exec(sql);
          if (results.length > 0 && results[0].values.length > 0) {
            const cols = results[0].columns;
            const vals = results[0].values[0];
            const obj = {};
            cols.forEach((c, i) => obj[c] = vals[i]);
            return obj;
          }
          return undefined;
        } catch (e) { throw e; }
      },
      all() {
        try {
          const results = self._db.exec(sql);
          if (results.length === 0) return [];
          const cols = results[0].columns;
          return results[0].values.map(vals => {
            const obj = {};
            cols.forEach((c, i) => obj[c] = vals[i]);
            return obj;
          });
        } catch (e) { throw e; }
      },
      run() {
        self._db.run(sql);
        self._save();
        return { changes: 1 };
      }
    };
  }

  _save() {
    const data = this._db.export();
    fs.writeFileSync(dbPath, Buffer.from(data));
  }
}

// Initialize synchronously using a shared module-level trick
let dbInstance = null;

function getDb() {
  if (dbInstance) return dbInstance;
  throw new Error('DB not initialized yet. Call initDb() first.');
}

async function initDb() {
  const SQL = await initSqlJs();
  let sqlDb;

  if (fs.existsSync(dbPath)) {
    const fileBuffer = fs.readFileSync(dbPath);
    sqlDb = new SQL.Database(fileBuffer);
  } else {
    sqlDb = new SQL.Database();
  }

  const db = new SyncDB(sqlDb);

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id       INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      email    TEXT,
      role     TEXT DEFAULT 'user',
      bio      TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS comments (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id    INTEGER,
      username   TEXT,
      content    TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS messages (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id   INTEGER,
      receiver_id INTEGER,
      content     TEXT,
      created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS files (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id     INTEGER,
      filename    TEXT,
      original    TEXT,
      uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Seed users
  const seedUsers = [
    ['admin',   'admin123',  'admin@vulnlab.local',   'admin'],
    ['alice',   'password',  'alice@vulnlab.local',   'user'],
    ['bob',     'bob12345',  'bob@vulnlab.local',     'user'],
    ['charlie', 'charlie',   'charlie@vulnlab.local', 'user'],
  ];
  for (const [u, p, e, r] of seedUsers) {
    try { db.prepare('INSERT INTO users (username,password,email,role) VALUES (?,?,?,?)').run(u,p,e,r); } catch(e) {}
  }

  // Seed comments
  const cnt = db.prepare('SELECT COUNT(*) as cnt FROM comments').get();
  if (cnt && cnt.cnt == 0) {
    db.prepare('INSERT INTO comments (user_id,username,content) VALUES (?,?,?)').run(2,'alice','Welcome to VulnLab! Try to hack this site 😄');
    db.prepare('INSERT INTO comments (user_id,username,content) VALUES (?,?,?)').run(3,'bob','I found something interesting in the admin panel...');
  }

  db._save();
  dbInstance = db;
  return db;
}

module.exports = { getDb, initDb };
