# New App Development Methodology

## 1. Scope & Thin Vertical Slice First
- Define the core user loop and smallest end-to-end slice (UI -> API -> DB) before polishing extras.
- Separate MVP/core workflow from nice-to-have features so scope stays tight.

## 2. Data & Auth First
- Design relational tables, foreign keys, indexes, and ownership relationships before writing UI forms.
- Lock down auth flows (PKCE/state/nonce, cookie flags, session/token validation) and resource ownership early.

## 3. Build, Break, & Harden
- Test happy paths, invalid/missing inputs, unauthorized access (IDOR/broken auth), and error states.
- Verify database constraints, environment fallbacks, and clean error handling (no leaking stack traces or secrets).

## 4. Ship & Iterate
- Get a working deployment live early, test real user flows, and log concrete bugs/improvements to tackle next.