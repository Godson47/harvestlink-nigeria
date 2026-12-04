# HarvestLink Nigeria

HarvestLink Nigeria is a responsive agricultural produce marketplace for farmers, buyers and supply-chain partners.

## Live project
- Website: https://harvestlink-nigeria.vercel.app
- Admin dashboard: https://harvestlink-nigeria.vercel.app/admin.html
- MongoDB Atlas project: `HarvestLink Nigeria`
- Database: `harvestlink`

## Stack
- Responsive static HTML/CSS/JavaScript marketplace
- One Vercel serverless API entry point (`api/index.js`) dispatching requests using the `path` query parameter. This keeps the project within the Vercel Hobby serverless-function limit.
- Shared server-side API handler at `api/_lib/handler.js`
- MongoDB Atlas database
- Signed HttpOnly, Secure session cookies for admin and user accounts
- Passwords stored as salted scrypt hashes for registered users

## Deploy and configure
The Vercel project needs these environment variables for production, preview and development:
- `MONGODB_URI` — secret MongoDB Atlas connection string
- `MONGODB_DB` — `harvestlink`
- `ADMIN_EMAIL` — administrator login email
- `ADMIN_PASSWORD` — strong administrator password
- `ADMIN_SESSION_SECRET` — long random secret used to sign session cookies

Never put database credentials or admin passwords in browser JavaScript, GitHub, or public files. See [MongoDB setup](docs/MONGODB_SETUP.md).

## Current functionality
- Public produce listings loaded from MongoDB; no fake sample listings are displayed when the database is empty
- Buyer requests saved to MongoDB and available to administrators
- Buyer account and farmer account registration
- Farmer registration collects farm details and identity information for KYC review
- Admin dashboard supports listing management, user status management, KYC approval/rejection, order status updates, report review, buyer request closure/reopening, CSV exports and an audit log
- Public verified-farmer directory only displays farmers approved by an administrator
- Listing records are marked verified when their seller name matches an approved farmer/farm name

## Production limitations to address before a public launch
- Identity-document file uploads are not enabled; KYC currently collects document type/number and an optional secure document URL.
- Password reset, email verification, login rate limiting, staff roles and a full account recovery workflow are not yet implemented.
- Product images use supplied image URLs. A managed image/file upload service is not connected.
- Order and payment status fields are for administrative tracking only. No payment processor, refunds or payment reconciliation is connected.
- Review privacy, consent, KYC document handling, backups, monitoring and incident response before entering real customer identity data at scale.

## Local development
Install dependencies with `npm install`. Configure the environment variables above in a local `.env` file (never commit it), then run the app through Vercel CLI or deploy to Vercel.
