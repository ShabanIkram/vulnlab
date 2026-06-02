// ============================================================
// VULNLAB - Intentionally Vulnerable Web Application
// FOR EDUCATIONAL USE ONLY - LOCAL LAB ENVIRONMENT
// ============================================================

const express      = require('express');
const session      = require('express-session');
const path         = require('path');
const { initDb }   = require('./db/database');

const app = express();

// VULNERABILITY: Weak session secret + no secure flags
app.use(session({
  secret: 'abc123',
  resave: false,
  saveUninitialized: true,
  cookie: { httpOnly: false, secure: false, maxAge: 1000 * 60 * 60 * 24 * 30 }
}));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));
// VULNERABILITY: uploads publicly accessible
app.use('/uploads', express.static(path.join(__dirname, 'public/uploads')));

// Start DB first, then load routes & listen
initDb().then(() => {
  const authRoutes    = require('./routes/auth');
  const dashRoutes    = require('./routes/dashboard');
  const commentRoutes = require('./routes/comments');
  const uploadRoutes  = require('./routes/upload');
  const adminRoutes   = require('./routes/admin');
  const searchRoutes  = require('./routes/search');

  app.use('/', authRoutes);
  app.use('/dashboard', dashRoutes);
  app.use('/comments', commentRoutes);
  app.use('/upload', uploadRoutes);
  app.use('/admin', adminRoutes);
  app.use('/search', searchRoutes);

  app.listen(3000, () => {
    console.log('\n  🔓 VulnLab running at http://localhost:3000');
    console.log('  FOR EDUCATIONAL USE ONLY\n');
  });
}).catch(err => {
  console.error('Failed to init DB:', err);
  process.exit(1);
});
