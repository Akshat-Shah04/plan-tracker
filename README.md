# Plan Tracker

A small web app that turns any timetable into a daily tracker. You tick off today's study blocks, and it counts minutes, weekly hours and your streak. It also shows the whole plan week by week, with notes, plus test scores and milestones.

It's a static site: plain HTML, CSS and JavaScript. There's no build step, no server code and no third-party script.

## Files

| File | What it does |
| --- | --- |
| `index.html`, `style.css`, `app.js` | The app |
| `reveal.js` | "Show passphrase" checkboxes |
| `config.js` | Optional Supabase address and public key for sync |
| `supabase.sql` | Table and security rules for sync |
| `vercel.json` | Security headers for the Vercel deployment |
| `manifest.webmanifest`, `icon*` | "Add to Home Screen" support |

No plans are stored in this repo. You add your plans inside the app, where they are encrypted.

## Security

### How it works

- On first use, you choose a passphrase of at least 12 characters. A few unrelated words work well.
- A key is derived from the passphrase using PBKDF2-SHA-256 with 600,000 rounds. Everything the app saves is encrypted with that key, using AES-256-GCM, before it is written anywhere. That covers your plans, ticks, notes, scores and even the sync sign-in token.
- The key exists only in memory while the app is open. The passphrase itself is never stored or sent anywhere.
- The app locks itself and clears the screen in three cases:
  - after 10 minutes without use;
  - 2 minutes after you switch to another app;
  - when you tap **Lock**.
- The content is also hidden while you are switched away, so the phone's recent-apps preview doesn't show it.
- Sync stores only ciphertext. Rows are filed under HMAC hashes, so the server can't even see the names of your plans. Each row is tied to its id, so the server can't swap rows around without the app noticing.
- Sign-in uses PKCE. A sign-in link from your email is useless to anyone who doesn't have the browser that asked for it.
- Backups are encrypted with your passphrase.

### If something gets compromised

| What gets compromised | What the attacker gets |
| --- | --- |
| **Supabase** (the database is leaked or the provider is hacked) | Encrypted blobs, hashed ids, your email address and timestamps. Your passphrase is needed to read anything. |
| **Vercel or GitHub**, while you are not using the app | Nothing. Neither of them stores any of your data. |
| **Your phone's storage** (copied, backed up, or another app reads the browser's storage) | Encrypted data only. |
| **Your phone while the app is unlocked** | Whatever is on screen. The app locks quickly to keep that window short. |

### What it can't protect against

- **Malicious code served by your hosting.** If Vercel, or someone who controls your Vercel or GitHub account, serves a modified `app.js`, that code runs as the app. It can capture your passphrase the next time you type it. No web app can fully defend against its own hosting being taken over. Turn on two-factor sign-in for GitHub, Vercel and Supabase, so a stolen password alone can't do this.
- **A fully compromised phone.** Malware with root access, or an app with accessibility permission, can read the screen and the keyboard. Encryption can't help once the operating system is hostile. Keep the phone updated, install apps only from the store, and don't grant accessibility permission to apps you don't trust.
- **A weak passphrase.** An attacker who has the encrypted data can try guesses offline. 600,000 rounds make each guess slow, but a short or common passphrase will still fall. If you think your passphrase has leaked, change it in **Plans → Security**. That re-encrypts everything and replaces the synced copy.

### Forgotten passphrase

Nobody can recover it, and that includes you. Use **Wipe this device** and start again. The data on the server stays encrypted and unreadable. You can delete those rows in the Supabase dashboard.

## Deploy on Vercel

1. Import the GitHub repo in Vercel with **Add New → Project**.
2. Set **Framework Preset** to *Other*. Leave **Build Command** and **Output Directory** empty.
3. Click **Deploy**. `vercel.json` adds the security headers:
   - a strict Content Security Policy;
   - no framing;
   - no referrer;
   - HSTS.

To run it locally, use `python -m http.server` and open http://localhost:8000.

## Sync between phone and laptop (optional)

1. Create a free project at supabase.com. Turn on two-factor sign-in for your Supabase account.
2. Open **SQL Editor**, paste in `supabase.sql` and run it.
3. Under **Authentication → URL Configuration**, set **Site URL** to your Vercel address, for example `https://your-app.vercel.app`. Add the same address under **Redirect URLs**.
4. Under **Project Settings → API**, copy the **Project URL** and the **anon public** key. Newer projects call it the **publishable** key. Paste both into `config.js`, commit and push. Vercel redeploys on its own.
5. In the app, go to **Plans → Sync**, enter your email and open the link in the same browser on the same device. Do this on each device.
6. On your second device, the app asks for the passphrase of your synced data. Enter the same passphrase you use on the first device, and from then on both devices use it.
7. Once your devices are signed in, turn off **Authentication → Sign In / Providers → Allow new users to sign up** in Supabase. This stops strangers from creating accounts in your project.

The anon key is public by design. The rules in `supabase.sql` block anyone who isn't signed in, and they keep each user's rows private. The rows are encrypted anyway.

## Adding a new timetable

1. In the app, go to **Plans** and tap **Copy prompt for Claude**.
2. Paste the prompt into Claude, describe your timetable after "My timetable:", and send it.
3. Paste the JSON that Claude returns into **Plans → Add a plan**, or pick it as a `.json` file.

If you import a plan with the same `id` as an existing plan, it replaces that plan and keeps your progress.

## Plan format (short)

```json
{
  "id": "python-dsa",
  "title": "Python DSA sprint",
  "start": "2027-01-04",
  "phases": ["Basics", "Practice"],
  "fields": { "main": "Topic", "practice": "Practice" },
  "days": {
    "weekday": [ { "time": "7:00–8:00", "title": "Topic", "field": "main", "min": 60 } ],
    "sat":     [ { "time": "1 h", "title": "Contest", "text": "Weekly contest: {main}", "min": 60 } ]
  },
  "weeks": [ { "phase": 0, "main": "Arrays", "practice": "20 problems", "hours": 6, "note": "optional" } ],
  "tests": [ { "id": "t1", "name": "Mock 1", "week": 2, "parts": ["Part A", "Part B"], "max": 50, "pass": 30 },
             { "id": "q1", "name": "Quiz", "week": 1, "kind": "points" } ],
  "milestones": [ { "week": 2, "text": "50 problems solved" } ]
}
```

- Every week runs for 7 days from `start`. Use a Monday as the start date.
- `days` keys can be `mon` to `sun`, or `weekday`, `weekend` or `all`. Each block shows either the week's value for `field` or a fixed `text`. `{field}` inside `text` is replaced with that week's value.
- `min` is the number of minutes a block counts towards the week's `hours` target when you tick it.
- `phases`, `tests`, `results`, `milestones`, `testsNote` and `note` are all optional.
