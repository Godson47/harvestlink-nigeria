# HarvestLink Nigeria

HarvestLink Nigeria is a responsive agricultural produce marketplace connecting farmers, buyers and supply-chain partners.

## Live project
- Home: https://harvestlink-nigeria.vercel.app
- Produce discovery: https://harvestlink-nigeria.vercel.app/products.html
- Account dashboard: https://harvestlink-nigeria.vercel.app/dashboard.html
- Administrator portal: https://harvestlink-nigeria.vercel.app/admin.html
- MongoDB Atlas database: `harvestlink`

## Stack
- Responsive HTML, CSS and JavaScript pages
- Vercel serverless API router at `api/index.js`, with shared request handling in `api/_lib/handler.js`
- MongoDB Atlas for accounts, produce, requests, filters, product categories, audit logs and subscriptions
- HttpOnly, Secure, SameSite session cookies
- Passwords hashed with Node.js scrypt
- Paystack checkout integration for monthly farmer subscriptions (requires a Paystack secret key)

## Vercel environment variables
Set these for Production, Preview and Development as appropriate:
- `MONGODB_URI` — MongoDB Atlas connection string
- `MONGODB_DB` — `harvestlink`
- `ADMIN_EMAIL` — administrator login email
- `ADMIN_PASSWORD` — strong administrator password
- `ADMIN_SESSION_SECRET` — long random signing secret
- `PAYSTACK_SECRET_KEY` — Paystack secret key, required to accept subscription payments
- `APP_URL` — canonical public URL, e.g. `https://harvestlink-nigeria.vercel.app`
- `RESEND_API_KEY` — Resend API key, required to send account password-recovery emails
- `RESEND_FROM` — optional verified sender, e.g. `HarvestLink Nigeria <accounts@yourdomain.ng>`; the sender must be permitted by your Resend account

Never put database credentials, admin passwords, or payment-provider secret keys in browser JavaScript, GitHub files, or public assets. See `docs/MONGODB_SETUP.md` and `docs/ADMIN_SETUP.md`.

## Current functionality
- Public produce discovery page with search, category, availability, location, price, quantity and verified-farmer filters
- Administrator-managed filter definitions, nested subfilters and product categories stored in MongoDB
- Default product classes and search filters are seeded once on first marketplace access
- Farmer and buyer registration and sign-in, signed-in password changes, and email-based password recovery with single-use 30-minute reset tokens
- Administrator password changes and primary-admin-managed sub-admin creation, deactivation/reactivation and password resets
- Farmer KYC identity image upload (JPG, PNG or WebP, maximum 600 KB); identity documents are served only through an authenticated administrator endpoint
- Farmer dashboard with listing submission, KYC state, subscription status and listing/sales statistics
- Produce submitted by farmers remains pending until an administrator approves it; rejected listings are deleted
- Buyer dashboard with request history and successful, unsuccessful and pending request totals
- Buyer requests are tied to the signed-in buyer account
- Monthly farmer subscription checkout of ₦5,000 via Paystack; server verifies payment before activating 30 days of access
- Admin dashboard for listings, members/KYC, orders, reports, buyer requests, filters, product classes, subscriptions, CSV exports and audit activity
- Verified farmer directory only shows farmers whose KYC has been approved

## Required launch checks
- Add `PAYSTACK_SECRET_KEY` in Vercel to activate subscription checkout. Until it is configured, the subscription endpoint intentionally returns a configuration error.
- Configure MongoDB Atlas Network Access to permit Vercel connections, using a restricted allowlist strategy appropriate for your setup.
- Test farmer KYC approval, subscription payment, listing approval/rejection, buyer request outcomes, backups and access control in a non-production test account before onboarding real users.
- Configure and test Resend password-recovery email delivery (`RESEND_API_KEY`, `APP_URL`, and a valid `RESEND_FROM`) before relying on forgotten-password recovery. Add rate limiting, email verification, operational monitoring and formal KYC retention/consent procedures before a wider public launch.
- Current produce photos use farmer-provided image URLs; a managed image storage service is not configured.

## Local development
Run `npm install`, set the environment variables in an untracked local `.env` file, and use the Vercel CLI or deploy to Vercel to run the serverless API.
