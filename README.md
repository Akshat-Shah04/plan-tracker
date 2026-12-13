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

- **One login for every device.** You sign in with your email and a passphrase of at least 12 characters. Use the same two on your phone and laptop, and your plans, ticks, notes and scores follow you. A few unrelated words make a good passphrase.
- **Keys come from the passphrase.** PBKDF2-SHA-256 with 600,000 rounds, salted with your email, turns the passphrase into a master key. HKDF then splits that into three:
  - an AES-256-GCM key that encrypts everything before it is saved or synced;
  - an HMAC key that scrambles the name of each synced item;
  - a separate sign-in secret, which is the only thing the server ever receives.
- **The server can't read your data.** The sign-in secret can't be turned back into the master key or the data key, and the passphrase itself is never stored or sent anywhere. Each synced row is also tied to its id, so the server can't swap rows around without the app noticing.
- **Keys live only in memory.** They are kept only while the app is unlocked. The copy on each device is encrypted too, including the sign-in details.
- **Auto-lock.** The app locks itself and clears the screen in three cases:
  - after 10 minutes without use;
  - 2 minutes after you switch to another app;
  - when you tap **Lock**.
- **Hidden in recent apps.** The content is hidden while you are switched away, so the phone's recent-apps preview doesn't show it.
- **Encrypted backups.** Backups are encrypted with your passphrase.

### If something gets compromised

| What gets compromised | What the attacker gets |
| --- | --- |
| **Supabase** (the database is leaked or the provider is hacked) | Encrypted blobs, hashed ids, your email address, timestamps and a hash of the sign-in secret. Your passphrase is needed to read anything. |
| **Vercel or GitHub**, while you are not using the app | Nothing. Neither of them stores any of your data. |
| **Your phone's storage** (copied, backed up, or another app reads the browser's storage) | Encrypted data only. |
| **Your phone while the app is unlocked** | Whatever is on screen. The app locks quickly to keep that window short. |

### What it can't protect against

- **Malicious code served by your hosting.** If Vercel, or someone who controls your Vercel or GitHub account, serves a modified `app.js`, that code runs as the app. It can capture your passphrase the next time you type it. No web app can fully defend against its own hosting being taken over. Turn on two-factor sign-in for GitHub, Vercel and Supabase, so a stolen password alone can't do this.
- **A fully compromised phone.** Malware with root access, or an app with accessibility permission, can read the screen and the keyboard. Encryption can't help once the operating system is hostile. Keep the phone updated, install apps only from the store, and don't grant accessibility permission to apps you don't trust.
- **A weak passphrase.** An attacker who has the encrypted data can try guesses offline. 600,000 rounds make each guess slow, but a short or common passphrase will still fall. If you think your passphrase has leaked, change it in **Plans → Security**. That re-encrypts everything, replaces the synced copy and signs out your other devices. Each of them asks once for the new passphrase.

### Lost phone

On another device, change your passphrase in **Plans → Security**. The lost phone can no longer sync, and the copy on it stays encrypted.

### Forgotten passphrase

Nobody can recover it, and that includes you. The synced copy is encrypted with it, so it can't be read either. Use **Remove from this device** and create a new account. You can delete the old rows and user in the Supabase dashboard.

## Deploy on Vercel

1. Import the GitHub repo in Vercel with **Add New → Project**.
2. Set **Framework Preset** to *Other*. Leave **Build Command** and **Output Directory** empty.
3. Click **Deploy**. `vercel.json` adds the security headers:
   - a strict Content Security Policy;
   - no framing;
   - no referrer;
   - HSTS.

To run it locally, use `python -m http.server` and open http://localhost:8000.

## Sync between phone and laptop

Without sync, everything stays on the device where you made it. To have the same login work everywhere:

1. Create a free project at supabase.com. Turn on two-factor sign-in for your Supabase account.
2. Open **SQL Editor**, paste in `supabase.sql` and run it.
3. Under **Authentication → URL Configuration**, set **Site URL** to your Vercel address, for example `https://your-app.vercel.app`. Confirmation emails link back there.
4. Under **Project Settings → API**, copy the **Project URL** and the **anon public** key. Newer projects call it the **publishable** key. Paste both into `config.js`, commit and push. Vercel redeploys on its own.
5. Open the app and create your account, or unlock if you made your login before sync was on. The app registers it for you. If Supabase asks you to confirm your email, open the link, then tap **Plans → Sync now**.
6. On your other devices, open the app and tap **Sign in** with the same email and passphrase.
7. Once you have your account, turn off **Authentication → Sign In / Providers → Allow new users to sign up** in Supabase. This stops strangers from creating accounts in your project.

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
