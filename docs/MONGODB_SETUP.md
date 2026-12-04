# MongoDB Atlas setup and operations

HarvestLink has its own MongoDB Atlas project and database. This setup does not modify other Atlas projects or the unrelated Supabase project.

## Vercel environment variables

Set these in Vercel Project Settings → Environment Variables for Production, Preview and Development:
- `MONGODB_URI`: the dedicated Atlas connection URI; keep it encrypted/secret.
- `MONGODB_DB`: `harvestlink`.
- `ADMIN_EMAIL`: the administrator login email.
- `ADMIN_PASSWORD`: a strong unique password; rotate the initial credential after first sign-in.
- `ADMIN_SESSION_SECRET`: a randomly generated secret of at least 32 bytes.

Redeploy after changing environment variables. Never commit `.env`, a MongoDB URI, passwords or session secrets.

## Atlas
The database is `harvestlink` on the `HarvestLinkCluster` free-tier cluster in the HarvestLink Nigeria project. The application database user is scoped to read/write access on `harvestlink`. The Atlas network access list currently permits dynamic Vercel egress; compensate with a dedicated least-privilege DB user, strong credentials, and periodic review. Tighten the network list if you later use static egress.

## API routes
- `GET /api/listings`: public active listings only
- `POST /api/requests`: validates and stores buyer requests
- `POST /api/admin/login`, `GET /api/admin/session`, `POST /api/admin/logout`
- `GET /api/admin/dashboard`: admin-only dashboard datasets
- `POST /api/admin/listings`, `PATCH /api/admin/listings/:id`, `DELETE /api/admin/listings/:id`
- `PATCH /api/admin/users/:id`, `PATCH /api/admin/orders/:id`, `PATCH /api/admin/reports/:id`

Admin sessions are signed server-side and stored in an HttpOnly, Secure, SameSite=Strict cookie with an eight-hour expiry. Credentials are checked on the server. Do not add privileged credentials to frontend JavaScript.

## Collections
`listings`, `users`, `orders`, `reports`, `buyer_requests`, `admin_audit_logs`, `categories`, `reviews`, `conversations`, `payments`, and `platform_settings`.

## Production-readiness caveats
- The admin login currently supports one configured administrator; implement individual staff accounts, MFA, password rotation/recovery, rate limiting, and alerts before a broad production launch.
- User suspension updates the marketplace user record only. It does not revoke external identity-provider sessions.
- Product image file upload is not implemented; listing images use HTTPS URLs.
- Payment statuses are bookkeeping only; no payment processor or reconciliation integration exists.
- Add backups, alerting, retention policies, privacy notices, and automated tests before using sensitive or live transaction data.
