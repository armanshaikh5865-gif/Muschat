# Muschat — Email and Password Authentication

A self-hosted Node.js + Express + PostgreSQL application. Authentication uses **email and password only**. There is no OTP, phone-number login, SMS provider, email-code flow, or Supabase dependency.

## Included
- Registration and login forms
- Password hashing with bcrypt (12 salt rounds); plaintext passwords are never stored
- PostgreSQL-backed sessions via `express-session` and `connect-pg-simple`
- HTTP-only, SameSite=Lax session cookies; Secure cookies in production
- Session ID rotation after successful registration/login
- Logout that destroys the server-side session
- Login/register rate limiting and generic invalid-credential errors
- Unique email addresses and server-side input validation
- Protected `/api/me` and profile endpoints
- PostgreSQL persistence for users, conversations and messages
- Direct conversations by username and protected message APIs

## Run locally with Docker
1. Install Docker Desktop.
2. Copy `.env.example` to `.env`.
3. Change the PostgreSQL password in `docker-compose.yml` and the matching `DATABASE_URL` in `.env` to a strong password.
4. Generate a long random `SESSION_SECRET` (at least 32 characters) and place it in `.env`.
5. Run `docker compose up --build`.
6. Open `http://localhost:3000`.

## Run without Docker
Requirements: Node.js 20+ and PostgreSQL 14+.

1. Create a PostgreSQL database named `muschat` and a database user.
2. Copy `.env.example` to `.env` and set `DATABASE_URL` and `SESSION_SECRET`.
3. Run `npm install`.
4. Run `npm start`.
5. Open `http://localhost:3000`.

Tables are created automatically at server startup, including the PostgreSQL session table.

## Deploy online
1. Push this folder to a GitHub repository.
2. Create a Docker-based web service with your hosting provider.
3. Create a managed PostgreSQL database and set `DATABASE_URL` to its connection string.
4. Set `NODE_ENV=production`, `DATABASE_SSL=true` if required by your provider, and a newly generated long `SESSION_SECRET`.
5. Deploy and test registration/login from two separate browsers/devices.
6. Use HTTPS. The session cookie is configured as Secure in production.

Never commit `.env`, expose database credentials, or share session secrets. Do not deploy with the example passwords/secrets. Review hosting prices and provider requirements before choosing a plan.

## API
- `POST /api/auth/register` — `{ "email": "name@example.com", "password": "at-least-8-characters" }`
- `POST /api/auth/login` — same fields
- `POST /api/auth/logout`
- `GET /api/me` — requires a valid session
- `PATCH /api/profile` — `{ "displayName": "Name", "username": "name_123" }`, requires a valid session
- `GET /api/conversations` — requires a valid session
- `POST /api/conversations/direct` — `{ "username": "other_user" }`
- `GET /api/conversations/:id/messages`
- `POST /api/conversations/:id/messages` — `{ "content": "Hello" }`

## Production security checklist
This is an application foundation, not a security audit or a guarantee of production readiness. Before a public launch, add and test CSRF/origin protection, CAPTCHA or bot controls, email verification/recovery flows if desired (not OTP), password reset with a secure one-time reset link, account deletion, abuse reporting/moderation, privacy policy, backups, monitoring, database migrations, and security review. Consider stronger password policy and breached-password checks. Rate limiting shown here is process-local; use a shared store such as Redis when running multiple app instances. The app does not provide end-to-end encryption.
