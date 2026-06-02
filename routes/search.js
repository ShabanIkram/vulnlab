// routes/search.js — SQL Injection + Reflected XSS
const express = require('express');
const router  = express.Router();
const { getDb } = require('../db/database');

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

// VULNERABILITY: UNION-based SQL Injection + Reflected XSS
// Payload: ' UNION SELECT id,username,password,email,role,bio FROM users --
router.get('/', requireLogin, (req, res) => {
  const q = req.query.q || '';
  const db = getDb();
  let results = [], error = null;
  try {
    const query = `SELECT id, username, email, bio FROM users WHERE username LIKE '%${q}%'`;
    results = db.prepareRaw(query).all();
  } catch (err) {
    error = 'Query Error: ' + err.message; // VULN: SQL error exposed
  }
  res.render('search', { user: req.session.user, q, results, error });
});

module.exports = router;
