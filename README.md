# HarvestLink Nigeria

HarvestLink Nigeria is an agricultural produce discovery and coordination marketplace.

## Live project
- Website: https://harvestlink-nigeria.vercel.app
- Admin dashboard: https://harvestlink-nigeria.vercel.app/admin.html
- MongoDB Atlas project: `HarvestLink Nigeria`
- Database: `harvestlink`

## Stack
- Static responsive marketplace frontend
- Vercel serverless API routes in `api/[[...path]].js`
- MongoDB Atlas database
- HttpOnly, Secure, SameSite=Strict signed admin session cookie

## Deploy and configure
The Vercel project needs these environment variables for all target environments:
- `MONGODB_URI` — secret MongoDB Atlas connection string for the dedicated `harvestlink` database
- `MONGODB_DB` — `harvestlink`
- `ADMIN_EMAIL` — administrator login email
- `ADMIN_PASSWORD` — strong administrator password
- `ADMIN_SESSION_SECRET` — long random secret used to sign session cookies

Never put database credentials or admin passwords in browser JavaScript, GitHub, or public files. See [MongoDB setup](docs/MONGODB_SETUP.md).

## Admin features
- Overview and counts
- Create, edit, publish/pause and delete produce listings
- Review member records and update profile status
- Update order fulfilment and payment-status fields
- Review reports and record admin notes
- Review buyer requests submitted through the public site
- CSV exports and administrator audit log

## Data model
Collections include `listings`, `users`, `orders`, `reports`, `buyer_requests`, `admin_audit_logs`, `categories`, `reviews`, `conversations`, `payments`, and `platform_settings`. Indexes are configured for common lookups.

## Important operational limits
- Only the initial administrator login is enabled; a full buyer/supplier account lifecycle and password recovery still need implementing before public user registration.
- Product image URLs are supported. Uploading image files requires a dedicated object-storage integration.
- Order/payment fields are administrative tracking fields only. No payment processor is connected, and updating a payment status does not move money.
- Demo produce cards are displayed when the live database has no published listings. Replace them with verified supplier data before representing them as real offers.
- Do not enter real customer data until privacy, account lifecycle, backups, monitoring, and operational processes have been reviewed.

## Local development
Install dependencies with `npm install`. Configure the environment variables above in a local `.env` file (never commit it), then run the app through Vercel CLI or deploy to Vercel.