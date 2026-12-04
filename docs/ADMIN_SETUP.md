# Admin dashboard

The HarvestLink admin dashboard now uses MongoDB Atlas, not Supabase.

- Open the dashboard at https://harvestlink-nigeria.vercel.app/admin.html
- Read the current setup, API, environment-variable and security instructions in [MONGODB_SETUP.md](MONGODB_SETUP.md).
- The dashboard uses server-side API routes and a signed HttpOnly session cookie. Do not put database credentials in browser code.

The former Supabase setup instructions and migration are retired. No external Supabase project is modified by this repository cleanup.