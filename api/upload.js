/**
 * DAITRA Serverless Upload Proxy
 * Admin-only: requires a Google ID token for an ADMIN_EMAILS account.
 * Forwards validated media to the configured Supabase Storage bucket.
 */

export const config = {
  api: {
    bodyParser: false, // Disable built-in Vercel body parser to receive raw stream
  },
};

const ADMIN_EMAILS = new Set(
  (process.env.ADMIN_EMAILS || 'yakshbarot597@gmail.com')
    .split(',').map((e) => e.trim().toLowerCase()).filter(Boolean)
);
const GOOGLE_CLIENT_IDS = new Set([
  process.env.GOOGLE_CLIENT_ID,
  process.env.VITE_GOOGLE_CLIENT_ID,
  '543056256986-j1o530gh5sjjlrvc91699gvf3k4eplau.apps.googleusercontent.com'
].filter(Boolean));
const ALLOWED_ORIGINS = new Set([
  'https://daitra-clothing-collection.onrender.com',
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  ...(process.env.ALLOWED_ORIGINS || '').split(',').map((o) => o.trim()).filter(Boolean)
]);
const UPLOAD_TYPES = [
  { ext: 'jpg', mime: 'image/jpeg', kind: 'image', test: (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  { ext: 'png', mime: 'image/png', kind: 'image', test: (b) => b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) },
  { ext: 'webp', mime: 'image/webp', kind: 'image', test: (b) => b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP' },
  { ext: 'gif', mime: 'image/gif', kind: 'image', test: (b) => ['GIF87a', 'GIF89a'].includes(b.subarray(0, 6).toString()) },
  { ext: 'mp4', mime: 'video/mp4', kind: 'video', test: (b) => b.subarray(4, 8).toString() === 'ftyp' },
  { ext: 'webm', mime: 'video/webm', kind: 'video', test: (b) => b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3 }
];

async function verifyAdmin(req) {
  const match = String(req.headers.authorization || '').match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  try {
    const resp = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(match[1].trim())}`);
    if (!resp.ok) return null;
    const info = await resp.json();
    const email = typeof info.email === 'string' ? info.email.toLowerCase() : '';
    const verified = info.email_verified === true || info.email_verified === 'true';
    const issuerOk = info.iss === 'accounts.google.com' || info.iss === 'https://accounts.google.com';
    if (!email || !verified || !issuerOk || Number(info.exp) * 1000 <= Date.now() ||
        !GOOGLE_CLIENT_IDS.has(info.aud) || !ADMIN_EMAILS.has(email)) return null;
    return { email };
  } catch { return null; }
}

async function getRawBody(readable) {
  const chunks = [];
  let total = 0;
  for await (const chunk of readable) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.length;
    if (total > 25 * 1024 * 1024) throw new Error('FILE_TOO_LARGE');
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

export default async function handler(req, res) {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') {
    res.status(200).end();
    return;
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  if (!(await verifyAdmin(req))) {
    return res.status(401).json({ error: 'Admin sign-in required.' });
  }

  try {
    const buffer = await getRawBody(req);
    if (!buffer || buffer.length === 0) {
      return res.status(400).json({ error: 'No file data received.' });
    }
    const detected = UPLOAD_TYPES.find((t) => buffer.length >= 12 && t.test(buffer));
    if (!detected) {
      return res.status(415).json({ error: 'Only JPG, PNG, WebP, GIF, MP4 or WebM files are allowed.' });
    }
    const sizeLimit = detected.kind === 'image' ? 5 * 1024 * 1024 : 25 * 1024 * 1024;
    if (buffer.length > sizeLimit) {
      return res.status(413).json({ error: 'File too large.' });
    }
    const SUPABASE_URL = process.env.VITE_SUPABASE_URL || process.env.SUPABASE_URL || '';
    const SUPABASE_ANON_KEY = process.env.VITE_SUPABASE_ANON_KEY || process.env.SUPABASE_ANON_KEY || '';
    if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
      return res.status(503).json({ error: 'Upload storage is not configured on the server.' });
    }
    const rawName = String(req.query.filename || 'upload')
      .replace(/\.[^.]*$/, '').replace(/[^A-Za-z0-9_-]+/g, '_').slice(0, 60) || 'upload';
    const bucketName = 'daitra_media';
    const fileName = `${Date.now()}_${rawName}.${detected.ext}`;
    const uploadRes = await fetch(`${SUPABASE_URL}/storage/v1/object/${bucketName}/${fileName}`, {
      method: 'POST',
      headers: {
        'apikey': SUPABASE_ANON_KEY,
        'Authorization': `Bearer ${SUPABASE_ANON_KEY}`,
        'Content-Type': detected.mime,
        'x-upsert': 'false'
      },
      body: buffer
    });
    if (!uploadRes.ok) {
      return res.status(502).json({ error: 'Failed to upload file to online storage.' });
    }
    return res.json({ url: `${SUPABASE_URL}/storage/v1/object/public/${bucketName}/${fileName}` });
  } catch (err) {
    if (err.message === 'FILE_TOO_LARGE') {
      return res.status(413).json({ error: 'File too large.' });
    }
    console.error('Serverless upload API error:', err.message);
    return res.status(500).json({ error: 'Upload failed.' });
  }
}
