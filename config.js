// Sync settings. Both values are public by design: Supabase calls this a "publishable" key.
// Your data is encrypted with your passphrase before it leaves the device, and the database
// rules in supabase.sql keep each user's rows private. Never put the secret key here.
window.TRACKER_CONFIG = {
  SUPABASE_URL: "https://etpwofegvuxafvdtvudg.supabase.co",
  SUPABASE_ANON_KEY: "sb_publishable_KqjjF71VnHYj2AALReSEJw_9Dzw-8Ce"
};
