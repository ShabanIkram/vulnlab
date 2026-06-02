// routes/dashboard.js — IDOR, CSRF
const express = require('express');
const router  = express.Router();
const { getDb } = require('../db/database');

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

router.get('/', requireLogin, (req, res) => {
  const db = getDb();
  const user     = req.session.user;
  const comments = db.prepare('SELECT * FROM comments ORDER BY created_at DESC').all().slice(0,10);
  const files    = db.prepare('SELECT * FROM files WHERE user_id = ?').all(user.id);
  res.render('dashboard', { user, comments, files });
});

// VULNERABILITY: IDOR — no ownership check on profile ID
// Attack: /dashboard/profile/1 → see admin profile + password
router.get('/profile/:id', requireLogin, (req, res) => {
  const db = getDb();
  const profile = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!profile) return res.status(404).send('User not found');
  res.render('profile', { user: req.session.user, profile });
});

// VULNERABILITY: CSRF — no token + IDOR — can update any user
router.post('/profile/:id/update', requireLogin, (req, res) => {
  const { bio, email } = req.body;
  const db = getDb();
  db.prepare('UPDATE users SET bio=?, email=? WHERE id=?').run(bio, email, req.params.id);
  res.redirect('/dashboard/profile/' + req.params.id);
});

// VULNERABILITY: IDOR on messages
router.get('/message/:id', requireLogin, (req, res) => {
  const db = getDb();
  const msg = db.prepare('SELECT * FROM messages WHERE id = ?').get(req.params.id);
  if (!msg) return res.status(404).send('Message not found');
  res.render('message', { user: req.session.user, msg });
});

module.exports = router;
