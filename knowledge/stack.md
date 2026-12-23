# New App Development Stack & Standards

## Stack Defaults
- Frontend: React, Vite, Tailwind CSS, shadcn/ui (mobile-first, clean and practical UI)
- Backend: Node.js, Express
- Database: PostgreSQL (Neon or Supabase) with parameterized queries or ORM
- Email: Resend (transactional email / verification / notifications)
- Auth & Sessions: Custom Google OAuth (PKCE, state, nonce) + HttpOnly, Secure, SameSite session cookies
- Hosting / Budget: $0/month free-tier-first mindset; avoid over-engineering or paid add-ons until needed

## Non-Negotiable Architecture Rules
- Never use raw string interpolation for SQL queries; always use parameterized queries ($1, $2...) or an ORM.
- Enforce server-side ownership and authorization checks on every protected route/query.
- Do not rely on manual CLI refresh scripts (like `npm run metricsrefresh`) for app state/metrics; compute live or use DB triggers/queries cleanly.
- Keep environment secrets in `.env` and never commit secrets or `.env` files.