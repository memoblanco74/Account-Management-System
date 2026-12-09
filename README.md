# Account Management System

Static app (`index.html`) hosted on GitHub Pages with Supabase as the backend.

- `supabase/accounts_api.sql`: database functions that check the user and permissions
- `supabase/functions/acc-files`: image upload and browsing (Supabase Storage, `images/accounts`)

Publish: Settings → Pages → Deploy from a branch → `main` / `(root)`

supabase/accounts_software.sql fills WFS/WFH apps from the PDQ installed-apps tables (pg_cron job acc-software-refresh, weekly, Sunday 03:00 UTC).
