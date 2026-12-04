# Connect HarvestLink Admin to a separate Supabase project

This repository's admin panel uses a dedicated Supabase project. It does not need or modify the Supabase project used by your other application.

## 1. Run the schema in the NEW project only
1. Open the new HarvestLink Supabase project.
2. Go to **SQL Editor → New query**.
3. Copy the contents of `supabase/migrations/202612040001_harvestlink_admin.sql` from this repository into the editor.
4. Review the SQL, confirm the project selector is your NEW HarvestLink project, then run it.
5. The migration creates the admin tables, row-level security policies, a user-profile trigger and a public product-image bucket. It is designed for a fresh, dedicated HarvestLink database. Do not run it against the other application's project.

## 2. Create your first administrator
1. In the new project's **Authentication → Users**, create a user for your own email (or use Sign Up in the app if you've added that flow).
2. Copy the user's UUID from Authentication → Users.
3. In the SQL Editor of the NEW project, run the following after replacing the UUID and email. Do not grant admin to an account you do not control:

```sql
update public.user_profiles
set role = 'super_admin', status = 'active'
where user_id = 'REPLACE-WITH-YOUR-AUTH-USER-UUID';

-- Verify the result:
select user_id, email, role, status
from public.user_profiles
where user_id = 'REPLACE-WITH-YOUR-AUTH-USER-UUID';
```

If the update affects zero rows, confirm that the user exists in Authentication → Users and that the profile trigger created the profile. If needed, create the profile from the new project's SQL Editor using that auth user's UUID and email.

## 3. Set the public browser credentials
1. In the NEW project's **Project Settings → API** (or **Connect** panel), copy the Project URL and the **publishable** key (legacy projects may call it the anon/public key).
2. Open `admin-config.js` in this repository and replace the two placeholders with those values.
3. Commit the change. These are browser-side public credentials; row-level security protects the data. Never use the `service_role` or a secret key in browser code, GitHub, or Vercel public environment variables.

## 4. Open the dashboard
After Vercel finishes redeploying, visit **https://harvestlink-nigeria.vercel.app/admin.html** and sign in with the Auth user email/password. Only an active `admin` or `super_admin` profile can enter the dashboard.

## Dashboard scope and limitations
- Manage product listings, upload listing images, set listing status, and delete listings.
- Review profiles and suspend/reactivate marketplace profile status.
- Update order and payment-status fields, review reports/disputes, view the admin activity log, and export CSV.
- The panel does not revoke active Auth sessions for suspended members. Payment collection/refunds, notifications, delivery integrations, and full financial reports need trusted server-side workflows before real commercial launch.
- The website's existing root page remains the separate static marketplace preview; this adds an admin route without replacing it.
