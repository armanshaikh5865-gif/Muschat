import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import helmet from 'helmet';
import bcrypt from 'bcryptjs';
import pg from 'pg';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import { rateLimit } from 'express-rate-limit';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const required = ['DATABASE_URL', 'SESSION_SECRET'];
for (const key of required) if (!process.env[key]) {
  console.error(`Missing ${key}. Copy .env.example to .env and configure it.`);
  process.exit(1);
}
if (process.env.SESSION_SECRET.length < 32) {
  console.error('SESSION_SECRET must be at least 32 characters.');
  process.exit(1);
}

const app = express();
const { Pool } = pg;
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: false } : undefined
});
const PgSession = connectPgSimple(session);
const production = process.env.NODE_ENV === 'production';
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  name: 'muschat.sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: production,
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many attempts. Please try again in 15 minutes.' }
});
const normalizeEmail = value => String(value || '').trim().toLowerCase();
const validEmail = value => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) && value.length <= 254;
const publicUser = user => ({ id: user.id, email: user.email, username: user.username, displayName: user.display_name });

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      email VARCHAR(254) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      username VARCHAR(24) UNIQUE,
      display_name VARCHAR(40),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS conversations (
      id BIGSERIAL PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS conversation_participants (
      conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY (conversation_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      content VARCHAR(4000) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS messages_conversation_time_idx ON messages(conversation_id, created_at);
    CREATE INDEX IF NOT EXISTS participants_user_idx ON conversation_participants(user_id);
  `);
}

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Please sign in to continue.' });
  next();
}
async function isParticipant(userId, conversationId) {
  const result = await pool.query(
    'SELECT 1 FROM conversation_participants WHERE user_id = $1 AND conversation_id = $2',
    [userId, conversationId]
  );
  return result.rowCount > 0;
}

app.get('/api/health', (_req, res) => res.json({ ok: true, app: 'Muschat' }));

app.post('/api/auth/register', authLimiter, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');
  if (!validEmail(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
  if (password.length < 8 || Buffer.byteLength(password, 'utf8') > 72) {
    return res.status(400).json({ error: 'Password must be 8–72 characters long.' });
  }
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email, username, display_name',
      [email, passwordHash]
    );
    await new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
    req.session.userId = result.rows[0].id;
    await new Promise((resolve, reject) => req.session.save(err => err ? reject(err) : resolve()));
    return res.status(201).json({ ok: true, user: publicUser(result.rows[0]) });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'An account with this email already exists. Please sign in.' });
    console.error('Registration error:', error);
    return res.status(500).json({ error: 'Registration failed. Please try again.' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');
  if (!validEmail(email) || !password || Buffer.byteLength(password, 'utf8') > 72) {
    return res.status(400).json({ error: 'Enter your email and password.' });
  }
  try {
    const result = await pool.query(
      'SELECT id, email, password_hash, username, display_name FROM users WHERE email = $1', [email]
    );
    const user = result.rows[0];
    // Use a generic response to avoid revealing whether an email is registered.
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Incorrect email or password.' });
    }
    await new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
    req.session.userId = user.id;
    await new Promise((resolve, reject) => req.session.save(err => err ? reject(err) : resolve()));
    return res.json({ ok: true, user: publicUser(user) });
  } catch (error) {
    console.error('Login error:', error);
    return res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(error => {
    if (error) return res.status(500).json({ error: 'Could not sign out. Please try again.' });
    res.clearCookie('muschat.sid', { httpOnly: true, secure: production, sameSite: 'lax' });
    res.json({ ok: true });
  });
});

app.get('/api/me', requireAuth, async (req, res) => {
  const result = await pool.query('SELECT id, email, username, display_name FROM users WHERE id = $1', [req.session.userId]);
  if (!result.rows[0]) return res.status(401).json({ error: 'Account not found.' });
  res.json({ user: publicUser(result.rows[0]) });
});

app.patch('/api/profile', requireAuth, async (req, res) => {
  const displayName = String(req.body?.displayName || '').trim();
  const username = String(req.body?.username || '').trim().toLowerCase();
  if (displayName.length < 1 || displayName.length > 40) return res.status(400).json({ error: 'Display name must be 1–40 characters.' });
  if (!/^[a-z0-9_]{3,24}$/.test(username)) return res.status(400).json({ error: 'Username must be 3–24 letters, numbers or underscores.' });
  try {
    const result = await pool.query(
      'UPDATE users SET display_name = $1, username = $2 WHERE id = $3 RETURNING id, email, username, display_name',
      [displayName, username, req.session.userId]
    );
    res.json({ user: publicUser(result.rows[0]) });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'That username is already taken.' });
    console.error(error); res.status(500).json({ error: 'Could not save profile.' });
  }
});

app.get('/api/conversations', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT c.id, c.updated_at,
        (SELECT json_build_object('id', u.id, 'username', u.username, 'displayName', u.display_name)
         FROM conversation_participants cp2 JOIN users u ON u.id = cp2.user_id
         WHERE cp2.conversation_id = c.id AND cp2.user_id <> $1 LIMIT 1) AS other_user,
        (SELECT json_build_object('content', m.content, 'createdAt', m.created_at, 'senderId', m.sender_id)
         FROM messages m WHERE m.conversation_id = c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message
      FROM conversations c JOIN conversation_participants cp ON cp.conversation_id = c.id
      WHERE cp.user_id = $1 ORDER BY c.updated_at DESC`, [req.session.userId]);
    res.json({ conversations: result.rows });
  } catch (error) { console.error(error); res.status(500).json({ error: 'Could not load conversations.' }); }
});

app.post('/api/conversations/direct', requireAuth, async (req, res) => {
  const username = String(req.body?.username || '').trim().replace(/^@/, '').toLowerCase();
  if (!/^[a-z0-9_]{3,24}$/.test(username)) return res.status(400).json({ error: 'Enter a valid username.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = (await client.query('SELECT id FROM users WHERE username = $1', [username])).rows[0];
    if (!found) throw Object.assign(new Error('No Muschat account has that username.'), { status: 404 });
    if (String(found.id) === String(req.session.userId)) throw Object.assign(new Error('You cannot start a chat with yourself.'), { status: 400 });
    const existing = (await client.query(`
      SELECT c.id FROM conversations c
      WHERE (SELECT count(*) FROM conversation_participants p WHERE p.conversation_id = c.id) = 2
      AND EXISTS (SELECT 1 FROM conversation_participants p WHERE p.conversation_id = c.id AND p.user_id = $1)
      AND EXISTS (SELECT 1 FROM conversation_participants p WHERE p.conversation_id = c.id AND p.user_id = $2) LIMIT 1`,
      [req.session.userId, found.id])).rows[0];
    let id = existing?.id;
    if (!id) {
      id = (await client.query('INSERT INTO conversations DEFAULT VALUES RETURNING id')).rows[0].id;
      await client.query('INSERT INTO conversation_participants(conversation_id,user_id) VALUES ($1,$2),($1,$3)', [id, req.session.userId, found.id]);
    }
    await client.query('COMMIT'); res.json({ id });
  } catch (error) {
    await client.query('ROLLBACK'); res.status(error.status || 500).json({ error: error.message || 'Could not start chat.' });
  } finally { client.release(); }
});

app.get('/api/conversations/:id/messages', requireAuth, async (req, res) => {
  if (!await isParticipant(req.session.userId, req.params.id)) return res.status(403).json({ error: 'You are not a participant in this conversation.' });
  try {
    const result = await pool.query(
      'SELECT id, sender_id AS "senderId", content, created_at AS "createdAt" FROM messages WHERE conversation_id = $1 ORDER BY created_at ASC LIMIT 500',
      [req.params.id]);
    res.json({ messages: result.rows });
  } catch (error) { console.error(error); res.status(500).json({ error: 'Could not load messages.' }); }
});

app.post('/api/conversations/:id/messages', requireAuth, async (req, res) => {
  const content = String(req.body?.content || '').trim();
  if (!content || content.length > 4000) return res.status(400).json({ error: 'Message must be between 1 and 4000 characters.' });
  if (!await isParticipant(req.session.userId, req.params.id)) return res.status(403).json({ error: 'You are not a participant in this conversation.' });
  try {
    const result = await pool.query(
      'INSERT INTO messages(conversation_id,sender_id,content) VALUES($1,$2,$3) RETURNING id,sender_id AS "senderId",content,created_at AS "createdAt"',
      [req.params.id, req.session.userId, content]);
    await pool.query('UPDATE conversations SET updated_at = NOW() WHERE id = $1', [req.params.id]);
    res.status(201).json({ message: result.rows[0] });
  } catch (error) { console.error(error); res.status(500).json({ error: 'Message could not be sent.' }); }
});

app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

await initializeDatabase();
const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`Muschat listening on port ${port}`));
