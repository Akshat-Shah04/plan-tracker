// Optional sync. Leave both empty to keep everything on this device only.
// To sync between phone and laptop, create a free Supabase project, run supabase.sql,
// and paste the Project URL (https://xxxx.supabase.co) and the anon public key here (see README.md).
// Both values are public by design. Your data is encrypted with your passphrase before it
// leaves the device, and the database rules in supabase.sql keep each user's rows private.
window.TRACKER_CONFIG = {
  SUPABASE_URL: "",
  SUPABASE_ANON_KEY: ""
};
