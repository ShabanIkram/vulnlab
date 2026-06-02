// ============================================================
// routes/auth.js — Login, Register, Logout
// VULNERABILITIES: SQL Injection, Plain-text passwords,
//                  No rate limiting, Broken Authentication
// ============================================================
const express = require('express');
const router  = express.Router();
const { getDb } = require('../db/database');

router.get('/', (req, res) => res.redirect('/login'));

router.get('/login', (req, res) => res.render('login', { error: null }));

// ================================================================
// VULNERABILITY 1: SQL INJECTION — Authentication Bypass
// Attack: username = admin' --   password = anything
// Attack: username = ' OR '1'='1' --
// Fix: db.prepare("SELECT * FROM users WHERE username=? AND password=?").get(u,p)
// ================================================================
router.post('/login', (req, res) => {
  const { username, password } = req.body;
  const db = getDb();

  // VULN: String concatenation — SQL Injection
  const query = `SELECT * FROM users WHERE username='${username}' AND password='${password}'`;

  let user;
  try {
    user = db.prepareRaw(query).get();
  } catch (err) {
    // VULN: Raw DB error exposed
    return res.render('login', { error: 'DB Error: ' + err.message });
  }

  if (!user) return res.render('login', { error: 'Invalid username or password.' });

  // VULN: No session.regenerate() = session fixation risk
  req.session.user = { id: user.id, username: user.username, role: user.role };

  return user.role === 'admin' ? res.redirect('/admin') : res.redirect('/dashboard');
});

router.get('/register', (req, res) => res.render('register', { error: null }));

// VULNERABILITY: Plain-text password storage
router.post('/register', (req, res) => {
  const { username, password, email } = req.body;
  if (!username || !password) return res.render('register', { error: 'Username and password required.' });
  const db = getDb();
  try {
    db.prepare('INSERT INTO users (username, password, email) VALUES (?, ?, ?)').run(username, password, email);
  } catch (err) {
    return res.render('register', { error: 'Username already taken.' });
  }
  res.redirect('/login');
});

// VULN: session.destroy() not called
router.get('/logout', (req, res) => {
  req.session.user = null;
  res.redirect('/login');
});

module.exports = router;
