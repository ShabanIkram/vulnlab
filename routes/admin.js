// routes/admin.js — Broken Access Control
const express = require('express');
const router  = express.Router();
const { getDb } = require('../db/database');

function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'admin')
    return res.status(403).render('error', { user: req.session.user || null, message: 'Access Denied. Admins only.' });
  next();
}

// VULNERABILITY: Accessible after SQLi bypass on login
// Shows all users with plain-text passwords
router.get('/', requireAdmin, (req, res) => {
  const db = getDb();
  const users    = db.prepare('SELECT * FROM users').all();
  const comments = db.prepare('SELECT * FROM comments ORDER BY created_at DESC').all();
  const files    = db.prepare('SELECT * FROM files ORDER BY uploaded_at DESC').all();
  res.render('admin', { user: req.session.user, users, comments, files });
});

router.post('/delete-user', requireAdmin, (req, res) => {
  const db = getDb();
  db.prepare('DELETE FROM users WHERE id = ?').run(req.body.id);
  res.redirect('/admin');
});

router.post('/reset-password', requireAdmin, (req, res) => {
  const db = getDb();
  db.prepare('UPDATE users SET password=? WHERE id=?').run(req.body.newpassword, req.body.id);
  res.redirect('/admin');
});

module.exports = router;
