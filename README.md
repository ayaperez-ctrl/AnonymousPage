# Slip Box – anonymous message website

Node.js + Express + MySQL. Each person registers, gets a public link
(`/u/yourname`), and reads anonymous notes in a private dashboard.

## Setup
1. Install Node 18+ and MySQL 8 (or MariaDB 10.5+).
2. Create the database and tables:
   `mysql -u root -p < schema.sql`
3. Copy `.env.example` to `.env`, fill in your MySQL details, and set a long random `SESSION_SECRET`.
4. `npm install`
5. `npm start` → open http://localhost:3000

## Notes
- Passwords are hashed with bcrypt. Sessions are signed, HttpOnly cookies.
- Messages store only the text and time (no IP, no user agent).
- Sending is rate-limited (8/min per IP, kept in memory only).
- For production: serve over HTTPS (reverse proxy such as Nginx or Caddy),
  set `NODE_ENV=production`, and use a dedicated MySQL user with only
  SELECT/INSERT/UPDATE/DELETE on the `slipbox` database.
