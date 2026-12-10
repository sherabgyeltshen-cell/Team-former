# AIM Team Former

Scan-in team formation for **NHDCL's AIM** events. Attendees scan a QR code and check in with their name. When the headcount is complete, an organiser forms **random, balanced teams**, and every attendee's phone turns into an **e-ticket** showing their team number and colour.

## Two portals

| | URL | Who | Login |
|---|---|---|---|
| **User portal** | `/` (`index.html`) | Attendees | None: scan or type the 6-letter event code |
| **Admin portal** | `/admin` (`admin.html`) | Organisers | Username + password |

**User portal:** join by QR or code · e-ticket with team number, colour and a verification QR · "My tickets" list kept on the phone.

**Admin portal:**
- **Events:** create events · live dashboard with the scan QR, presenter mode and a live headcount · close check-in · form, reshuffle or clear teams · let late arrivals join (they go to the smallest team) · add people without a phone · remove duplicates · CSV export · delete events
- **Verify:** scan an attendee's ticket QR to see ✓ VALID and their team
- **Admins** (owner only): add or remove organisers with an *Owner* or *Admin* role
- **Account:** change your password

## Project layout

```
index.html          User portal
admin.html          Admin portal
common.js           Shared config (Supabase URL + publishable key), API helper, QR drawing
style.css           Shared styles (AIM neon-orange theme)
aim-logo.webp       NHDCL's AIM logo, transparent background
vercel.json         Security headers, /admin route, no-cache for admin
supabase/schema.sql Complete database: tables, security, and every tf_* function
```

There is no build step, no framework and no npm install. It's a static site. QR codes are drawn with [`qrcode-generator`](https://github.com/kazuhikoarase/qrcode-generator) from cdnjs.

## Deploy on Vercel

1. In Vercel, go to **Add New… → Project → Import** this GitHub repository.
2. **Framework Preset:** `Other`. Leave **Build Command** and **Output Directory** empty (root).
3. Click **Deploy**. Every push to `main` redeploys automatically.
4. **Straight after the first deploy, open `https://<your-site>/admin` and create the owner account.** The first person to open the admin page while no admins exist becomes the owner.

The NHDCL's AIM logo is `aim-logo.webp` (transparent background). Replace that file to change it everywhere.

## Backend (Supabase)

The site talks to the Supabase project **nhdcl-team-former** (region `ap-south-1`), which is already set up. The URL and the **publishable** key in `common.js` are meant to be public. The database cannot be read or changed directly with that key:

- All tables have Row Level Security on, with no policies and no table privileges for `anon`.
- The browser can only call the `tf_*` database functions. Every admin function checks a login token.
- Passwords are bcrypt-hashed. Login tokens are 32 random bytes, stored only as SHA-256 hashes, and expire after 12 hours.
- 8 wrong passwords lock that account for 15 minutes.

To run your own copy: create a Supabase project, paste `supabase/schema.sql` into **SQL Editor** and run it, then put that project's URL and publishable key into `common.js`.

## Run locally

```bash
npx serve .
# then open http://localhost:3000 and http://localhost:3000/admin.html
```
