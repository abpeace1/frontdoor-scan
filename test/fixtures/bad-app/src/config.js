// Client-side config — should trigger multiple critical findings
export const supabase = {
  url: 'https://xyz.supabase.co',
  serviceRoleKey: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' + 'eyJyb2xlIjoic2VydmljZV9yb2xlIn0.fake',
  anonKey: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' + 'anon.fake'
};

const stripeSecret = 'sk_live_' + '51ABC123DEF456GHI789JKLmnop';
const openaiKey = 'sk-' + 'abcdefghijklmnopqrstuvwxyz1234567890ABCDEF';
const anthropic = 'sk-ant-api03-' + 'abcdefghijklmnopqrstuvwxyz';