// routes/comments.js — Stored XSS, Reflected XSS, No CSRF
const express = require('express');
const router  = express.Router();
const { getDb } = require('../db/database');

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

// VULNERABILITY: Stored XSS — content saved & rendered as raw HTML
// Payload: <script>alert('XSS')</script>
router.post('/post', requireLogin, (req, res) => {
  const { content } = req.body;
  const user = req.session.user;
  if (!content) return res.redirect('/dashboard');
  const db = getDb();
  db.prepare('INSERT INTO comments (user_id, username, content) VALUES (?, ?, ?)').run(user.id, user.username, content);
  res.redirect('/dashboard');
});

// VULNERABILITY: Reflected XSS in search + SQL injection in LIKE query
router.get('/search', requireLogin, (req, res) => {
  const q = req.query.q || '';
  const db = getDb();
  let results = [];
  try {
    results = db.prepareRaw(`SELECT * FROM comments WHERE content LIKE '%${q}%'`).all();
  } catch(e) {}
  res.render('comment_search', { user: req.session.user, q, results });
});

// VULNERABILITY: No CSRF + No ownership check
router.post('/delete', requireLogin, (req, res) => {
  const { id } = req.body;
  const db = getDb();
  db.prepare('DELETE FROM comments WHERE id = ?').run(id);
  res.redirect('/dashboard');
});

module.exports = router;
