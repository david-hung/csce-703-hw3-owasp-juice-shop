# Secure Login Form (CSCE 702 HW 3 — OWASP Juice Shop)

A small login form built to demonstrate secure design against the kinds of
vulnerabilities found in [OWASP Juice Shop](https://owasp-juice.shop): SQL
injection login bypass, XSS, and weak authentication handling.

## What this is

- `public/index.html`, `public/style.css`, `public/script.js` — the login
  page and its **client-side** validation.
- `server/server.js`, `server/db.js` — an Express API that re-validates
  everything **server-side** and checks credentials against a small SQLite
  (`sql.js`) database.

## Running it

```bash
npm install
npm start
```

Then open `http://localhost:3000`. Demo account: `student@example.com` /
`Passw0rd!`.

## What was implemented

The form collects an email and password and checks, before submitting, that
neither field is empty, that the email contains an `@`, and that the
password is at least 8 characters. On submit it `fetch`-POSTs JSON to
`/api/login`. The server independently re-validates the same rules (plus a
stricter email-format regex), looks up the user with a parameterized SQL
query, and compares the password with `bcryptjs`. Both success and failure
paths return a generic JSON message that the client renders as plain text.

## How it was implemented

**Client-side (`script.js`)**: a `validateForm()` function checks for empty
fields, `email.includes("@")`, and `password.length >= 8`, writing errors
next to each field and blocking the `fetch` call until all pass. Server
responses are written with `textContent`, never `innerHTML`, so returned
text can't be parsed as markup.

**Server-side (`server.js`, `db.js`)**: `validateCredentials()` repeats the
same checks (this layer is authoritative — the client-side checks can be
skipped entirely by disabling JS or calling the API directly). Passwords
are hashed with `bcryptjs` (`bcrypt.hashSync(password, 10)`) and never
stored or compared in plaintext. The user lookup uses a parameterized
statement — `db.prepare("SELECT ... WHERE email = ?").bind([email])` — so
attacker input is always treated as data, never as part of the SQL text.
`helmet` adds security headers including a Content-Security-Policy, and
`express-rate-limit` throttles repeated login attempts per IP.

## Security measures and the vulnerabilities they target

| Vulnerability | Mitigation in this project |
| --- | --- |
| SQL injection login bypass (e.g. `' OR '1'='1' --`) | Parameterized queries via `sql.js` prepared statements — user input is bound as a parameter, never concatenated into SQL text |
| Reflected/DOM-based XSS | Server never reflects raw user input in responses; client renders all server messages with `textContent`; `helmet`'s CSP blocks inline scripts |
| Authentication bypass / credential stuffing | Passwords hashed with `bcrypt` (10 salt rounds); generic "Invalid email or password" message on both wrong-user and wrong-password (no account enumeration); per-IP rate limiting on `/api/login` |
| Client-only validation being trusted | All validation rules are re-implemented and enforced server-side, since client JS can always be bypassed |
