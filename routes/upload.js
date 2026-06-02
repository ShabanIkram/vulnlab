// routes/upload.js — Unrestricted File Upload, Command Injection
const express = require('express');
const router  = express.Router();
const multer  = require('multer');
const path    = require('path');
const { exec } = require('child_process');
const { getDb } = require('../db/database');

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

// VULNERABILITY: No file type restriction, original filename preserved
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, path.join(__dirname, '../public/uploads')),
  filename: (req, file, cb) => cb(null, file.originalname) // VULN: original name kept
});
const upload = multer({ storage }); // VULN: no fileFilter

router.get('/', requireLogin, (req, res) => {
  const db = getDb();
  const files = db.prepare('SELECT * FROM files ORDER BY uploaded_at DESC').all();
  res.render('upload', { user: req.session.user, files, message: null });
});

router.post('/', requireLogin, upload.single('file'), (req, res) => {
  const db = getDb();
  if (!req.file) {
    const files = db.prepare('SELECT * FROM files ORDER BY uploaded_at DESC').all();
    return res.render('upload', { user: req.session.user, files, message: 'No file selected.' });
  }
  db.prepare('INSERT INTO files (user_id, filename, original) VALUES (?, ?, ?)').run(req.session.user.id, req.file.filename, req.file.originalname);
  const files = db.prepare('SELECT * FROM files ORDER BY uploaded_at DESC').all();
  res.render('upload', { user: req.session.user, files, message: `File uploaded: <a href="/uploads/${req.file.filename}">${req.file.filename}</a>` });
});

// VULNERABILITY: Command Injection — user input goes into exec()
// Attack: /upload/info?file=x;id  or  ?file=x;whoami  or  ?file=x;cat /etc/passwd
router.get('/info', requireLogin, (req, res) => {
  const filename = req.query.file || '';
  const cmd = `file public/uploads/${filename}`; // VULN: no sanitization
  exec(cmd, (err, stdout, stderr) => {
    res.render('fileinfo', { user: req.session.user, filename, output: stdout || stderr || 'No output' });
  });
});

module.exports = router;
