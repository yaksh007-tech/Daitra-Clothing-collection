import express from 'express';
import cors from 'cors';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 10000;
app.disable('x-powered-by');
app.set('trust proxy', 1);

// --- Security configuration -------------------------------------------------
const OWNER_EMAIL = 'yakshbarot597@gmail.com';
const ADMIN_EMAILS = new Set(
  (process.env.ADMIN_EMAILS || OWNER_EMAIL)
    .split(',').map((e) => e.trim().toLowerCase()).filter(Boolean)
);
// Public OAuth client IDs (identifiers, not secrets). The frontend default is
// kept so token audience checks work even before GOOGLE_CLIENT_ID is set.
const GOOGLE_CLIENT_IDS = new Set([
  process.env.GOOGLE_CLIENT_ID,
  process.env.VITE_GOOGLE_CLIENT_ID,
  '543056256986-j1o530gh5sjjlrvc91699gvf3k4eplau.apps.googleusercontent.com'
].filter(Boolean));
const PRODUCTION_ORIGIN = 'https://daitra-clothing-collection.onrender.com';
const ALLOWED_ORIGINS = new Set([
  PRODUCTION_ORIGIN,
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  'http://localhost:10000',
  'http://127.0.0.1:10000',
  ...(process.env.ALLOWED_ORIGINS || '').split(',').map((o) => o.trim()).filter(Boolean)
]);

// Security headers on every response (static bundle + API alike; this runs
// before CORS, static serving, and all routes). CSP origins are exactly the
// providers the storefront uses: Google Identity Services sign-in
// (accounts.google.com), Razorpay Checkout (*.razorpay.com: checkout script,
// payment iframe, API/analytics connections), Supabase REST/Realtime
// (*.supabase.co), and Google Fonts. Product/review images and videos can be
// admin-supplied URLs on arbitrary HTTPS hosts (plus data:/blob: previews),
// so img-src/media-src allow https: rather than a fixed host list.
// style-src keeps 'unsafe-inline' because React inline styles and the
// Google/Razorpay widgets inject style elements/attributes; scripts have no
// inline allowance (the Vite bundle and both provider scripts are external).
const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self' https://accounts.google.com https://*.razorpay.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com https://*.razorpay.com",
  "img-src 'self' data: blob: https:",
  "font-src 'self' data: https://fonts.gstatic.com",
  "connect-src 'self' https://*.supabase.co wss://*.supabase.co https://accounts.google.com https://*.razorpay.com",
  "frame-src https://accounts.google.com https://*.razorpay.com",
  "media-src 'self' data: blob: https:",
  "worker-src 'self' blob:",
  "manifest-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self' https://*.razorpay.com",
  "frame-ancestors 'self'",
  'upgrade-insecure-requests'
].join('; ');

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  // Payment stays enabled for Razorpay and identity credentials for Google
  // sign-in; device sensors/camera/mic/geolocation are not used by the store.
  res.setHeader('Permissions-Policy', [
    'accelerometer=()',
    'autoplay=(self)',
    'camera=()',
    'display-capture=()',
    'encrypted-media=(self)',
    'fullscreen=(self)',
    'geolocation=()',
    'gyroscope=()',
    'identity-credentials-get=(self "https://accounts.google.com")',
    'magnetometer=()',
    'microphone=()',
    'midi=()',
    'payment=(self "https://checkout.razorpay.com" "https://api.razorpay.com")',
    'picture-in-picture=(self)',
    'publickey-credentials-get=(self "https://accounts.google.com")',
    'screen-wake-lock=()',
    'usb=()',
    'xr-spatial-tracking=()'
  ].join(', '));
  next();
});

// CORS: same-origin and known dev origins only (was fully open).
app.use(cors({
  origin(origin, callback) {
    if (!origin || ALLOWED_ORIGINS.has(origin)) return callback(null, true);
    return callback(null, false);
  },
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({
  limit: '100kb',
  verify: (req, res, buf) => { req.rawBody = buf; }
}));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));

// Small in-memory rate limiter (per IP, per bucket). Render free tier is a
// single instance, so this is effective enough for abuse dampening.
const rateBuckets = new Map();
function rateLimit(bucket, max, windowMs) {
  return (req, res, next) => {
    const now = Date.now();
    const key = `${bucket}:${req.ip || req.socket?.remoteAddress || 'unknown'}`;
    const hits = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
    if (hits.length >= max) {
      return res.status(429).json({ success: false, error: 'Too many requests. Please try again later.' });
    }
    hits.push(now);
    rateBuckets.set(key, hits);
    if (rateBuckets.size > 5000) rateBuckets.clear();
    return next();
  };
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function isValidEmail(value) {
  return typeof value === 'string' && value.length <= 254 && EMAIL_RE.test(value.trim());
}
function safeOrigin(req) {
  const origin = req.headers.origin;
  return origin && ALLOWED_ORIGINS.has(origin) ? origin : PRODUCTION_ORIGIN;
}

// Verify a Google ID token with Google's tokeninfo endpoint (checks the
// signature and expiry server-side), then enforce audience/issuer/email.
async function verifyGoogleUser(req) {
  const header = req.headers.authorization || '';
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  let info;
  try {
    const resp = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(match[1].trim())}`
    );
    if (!resp.ok) return null;
    info = await resp.json();
  } catch {
    return null;
  }
  const email = typeof info.email === 'string' ? info.email.toLowerCase() : '';
  const emailVerified = info.email_verified === true || info.email_verified === 'true';
  const issuerOk = info.iss === 'accounts.google.com' || info.iss === 'https://accounts.google.com';
  const notExpired = Number(info.exp) * 1000 > Date.now();
  if (!email || !emailVerified || !issuerOk || !notExpired || !GOOGLE_CLIENT_IDS.has(info.aud)) {
    return null;
  }
  return { email };
}

async function requireAdmin(req, res, next) {
  const user = await verifyGoogleUser(req);
  if (!user) {
    return res.status(401).json({ success: false, error: 'Sign in with Google to continue.' });
  }
  if (!ADMIN_EMAILS.has(user.email)) {
    return res.status(403).json({ success: false, error: 'This Google account is not an admin.' });
  }
  req.adminUser = user;
  return next();
}

// Serve static assets from the Vite build directory
app.use(express.static(path.join(__dirname, 'dist')));

// POST endpoint for sending email notifications
app.post('/api/send-email', rateLimit('send-email', 30, 60 * 60 * 1000), async (req, res) => {
  try {
    const body = req.body;
    let order, recipientType, recipientEmail;
    
    if (body.order) {
      order = body.order;
      recipientType = body.recipientType || 'owner';
      recipientEmail = body.recipientEmail;
    } else {
      order = body;
      recipientType = 'owner';
      recipientEmail = null;
    }

    if (!order || !order.orderId || !order.customerInfo || !order.items || !order.totals) {
      return res.status(400).json({ error: 'Invalid or incomplete order data.' });
    }

    // Payload validation: this endpoint stays usable by guest checkout, so it
    // must not become an arbitrary email relay. Only the app's own order
    // notifications, to the owner or to the order's own customer email.
    if (!['owner', 'customer'].includes(recipientType)) {
      return res.status(400).json({ error: 'Invalid recipient type.' });
    }
    if (!/^[A-Za-z0-9-]{3,32}$/.test(String(order.orderId))) {
      return res.status(400).json({ error: 'Invalid order ID.' });
    }
    const ci = order.customerInfo;
    if (!isValidEmail(ci.email) || typeof ci.name !== 'string' || !ci.name.trim() || ci.name.length > 100) {
      return res.status(400).json({ error: 'Invalid customer details.' });
    }
    for (const field of ['phone', 'address', 'city', 'pincode']) {
      if (ci[field] !== undefined && (typeof ci[field] !== 'string' || ci[field].length > 300)) {
        return res.status(400).json({ error: 'Invalid customer details.' });
      }
    }
    if (recipientType === 'customer' && recipientEmail &&
        String(recipientEmail).toLowerCase() !== String(ci.email).toLowerCase()) {
      return res.status(400).json({ error: 'Recipient does not match the order email.' });
    }
    if (!Array.isArray(order.items) || order.items.length === 0 || order.items.length > 50) {
      return res.status(400).json({ error: 'Invalid order items.' });
    }
    for (const item of order.items) {
      const qty = Number(item?.quantity);
      const price = Number(item?.price);
      if (!item || typeof item.title !== 'string' || item.title.length > 200 ||
          !Number.isFinite(qty) || qty < 1 || qty > 100 ||
          !Number.isFinite(price) || price < 0 || price > 10000000) {
        return res.status(400).json({ error: 'Invalid order items.' });
      }
      item.quantity = qty;
      item.price = price;
    }
    for (const field of ['subtotal', 'finalTotal']) {
      const value = Number(order.totals[field]);
      if (!Number.isFinite(value) || value < 0 || value > 100000000) {
        return res.status(400).json({ error: 'Invalid order totals.' });
      }
      order.totals[field] = value;
    }
    order.totals.discountAmount = Math.max(0, Number(order.totals.discountAmount) || 0);
    if (order.status !== undefined &&
        (!Number.isInteger(Number(order.status)) || Number(order.status) < 0 || Number(order.status) > 5)) {
      return res.status(400).json({ error: 'Invalid order status.' });
    }
    order.status = Number(order.status) || 0;
    if (order.paymentType !== undefined &&
        (typeof order.paymentType !== 'string' || order.paymentType.length > 120)) {
      return res.status(400).json({ error: 'Invalid payment type.' });
    }

    const apiKey = process.env.BREVO_API_KEY;
    if (!apiKey) {
      return res.status(500).json({ error: 'Brevo API key configuration is missing on the server.' });
    }

    const isOnline = order.paymentType !== 'Cash on Delivery (COD)';

    const targetEmail = recipientType === 'customer' 
      ? (recipientEmail || order.customerInfo.email)
      : OWNER_EMAIL;

    const targetName = recipientType === 'customer'
      ? order.customerInfo.name
      : 'DAITRA Owner';

    const isCompleted = recipientType === 'customer' && order.status === 4;
    const isCancelled = order.status === 5;

    const subject = isCancelled
      ? (recipientType === 'customer'
        ? `❌ ORDER CANCELLED — ID: ${order.orderId} (DAITRA Couture)`
        : `🚨 ORDER CANCELLED BY CUSTOMER — ID: ${order.orderId}`)
      : (isCompleted
        ? `🎉 ORDER COMPLETED — ID: ${order.orderId} (DAITRA Couture)`
        : (recipientType === 'customer'
          ? `🎉 ORDER CONFIRMED — ID: ${order.orderId} (DAITRA Couture)`
          : `🔔 NEW ORDER CAPTURED — ID: ${order.orderId} (${isOnline ? 'Online' : 'COD'})`));

    // Dynamic website origin for absolute image and page routing URLs
    const origin = safeOrigin(req);
    const websiteUrl = origin.endsWith('/') ? origin : (origin + '/');

    const getAbsoluteImageUrl = (imgUrl, baseUrl) => {
      if (!imgUrl) return '';
      if (typeof imgUrl !== 'string') return '';
      if (imgUrl.startsWith('https://')) {
        return imgUrl;
      }
      const relativePath = imgUrl.startsWith('/') ? imgUrl.substring(1) : imgUrl;
      return baseUrl + relativePath;
    };

    const itemsRows = order.items.map(item => {
      const itemImgUrl = getAbsoluteImageUrl(item.image, websiteUrl);
      return `
        <tr>
          <td style="padding: 10px; border-bottom: 1px solid #eeeeee; width: 50px; text-align: center;">
            <img src="${escapeHtml(itemImgUrl)}" alt="${escapeHtml(item.title)}" style="width: 45px; height: 45px; object-fit: cover; border-radius: 4px; border: 1px solid #dddddd;" />
          </td>
          <td style="padding: 10px; border-bottom: 1px solid #eeeeee; font-weight: 500; text-align: left;">${escapeHtml(item.title)}</td>
          <td style="padding: 10px; border-bottom: 1px solid #eeeeee; text-align: center;">${escapeHtml(item.selectedSize)}</td>
          <td style="padding: 10px; border-bottom: 1px solid #eeeeee; text-align: center;">${item.quantity}</td>
          <td style="padding: 10px; border-bottom: 1px solid #eeeeee; text-align: right;">₹${(item.price * item.quantity).toLocaleString('en-IN')}</td>
        </tr>
      `;
    }).join('');

    const introHtml = isCancelled
      ? (recipientType === 'customer'
        ? `
          <h2 style="font-size: 18px; margin-top: 0; color: #dc3545;">Your order has been cancelled</h2>
          <p style="font-size: 14px; line-height: 1.6; color: #555555;">This email confirms that your order <strong>${escapeHtml(order.orderId)}</strong> has been cancelled at your request. If any payment was made online, it will be automatically refunded to your original payment method within 5-7 business days.</p>
        `
        : `
          <h2 style="font-size: 18px; margin-top: 0; color: #dc3545;">Order Cancelled by Customer</h2>
          <p style="font-size: 14px; line-height: 1.6; color: #555555;">Customer <strong>${escapeHtml(order.customerInfo.name)}</strong> has cancelled order <strong>${escapeHtml(order.orderId)}</strong> from the tracking dashboard. Please do not process or ship this order.</p>
        `)
      : (isCompleted
        ? `
          <h2 style="font-size: 18px; margin-top: 0; color: #111111;">Your order is completed, ${escapeHtml(order.customerInfo.name)}!</h2>
          <p style="font-size: 14px; line-height: 1.6; color: #555555;">Thank you for shopping at DAITRA Couture! We are pleased to confirm that your order has been successfully delivered and completed. We hope you absolutely love your handcrafted traditional outfit. Below is the final summary invoice of your purchase.</p>
        `
        : (recipientType === 'customer'
          ? `
            <h2 style="font-size: 18px; margin-top: 0; color: #111111;">Thank you for shopping at DAITRA, ${escapeHtml(order.customerInfo.name)}!</h2>
            <p style="font-size: 14px; line-height: 1.6; color: #555555;">We are thrilled to confirm your order. Our boutique artisans in Ahmedabad are already preparing your traditional garments with the utmost care. Below are your order details and delivery invoice.</p>
          `
          : `
            <h2 style="font-size: 18px; margin-top: 0; color: #111111;">Hello DAITRA Owner,</h2>
            <p style="font-size: 14px; line-height: 1.6; color: #555555;">You have received a new customer order on your website dashboard. Below are the order receipt and payment parameters for fulfillment.</p>
          `));

    const ctaHtml = (recipientType === 'customer' && !isCancelled)
      ? `
        <!-- Track & Cancel Order CTA -->
        <div style="margin: 25px 30px; text-align: center;">
          <a href="${websiteUrl}#/track/${order.orderId}" style="display: inline-block; padding: 12px 24px; border-radius: 4px; font-size: 14px; font-weight: bold; background-color: #0b0b0b; border: 1.5px solid #D4AF37; color: #D4AF37; text-decoration: none; margin: 5px; text-transform: uppercase; letter-spacing: 1px;">
            Track Order Details
          </a>
          ${(order.status < 4) ? `
            <a href="${websiteUrl}#/track/${order.orderId}?cancel=true" style="display: inline-block; padding: 12px 24px; border-radius: 4px; font-size: 14px; font-weight: bold; background-color: #721c24; border: 1.5px solid #f5c6cb; color: #f8d7da; text-decoration: none; margin: 5px; text-transform: uppercase; letter-spacing: 1px;">
              Cancel Order
            </a>
          ` : ''}
        </div>
      `
      : '';

    const htmlContent = `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="utf-8">
        <title>${isCompleted ? 'Order Completed' : (recipientType === 'customer' ? 'Order Confirmation' : 'New Order Alert')}</title>
      </head>
      <body style="font-family: Arial, sans-serif; background-color: #f6f6f6; margin: 0; padding: 20px; color: #333333;">
        <div style="background-color: #ffffff; max-width: 600px; margin: 0 auto; border: 1px solid #dddddd; box-shadow: 0 4px 10px rgba(0,0,0,0.05);">
          <!-- Header -->
          <div style="background-color: #0b0b0b; padding: 30px; text-align: center; border-bottom: 3px solid #D4AF37;">
            <img src="${websiteUrl}assets/logo.png" alt="DAITRA Couture Logo" style="width: 80px; height: 80px; margin-bottom: 15px; border-radius: 50%; border: 2px solid #D4AF37; background-color: #0b0b0b; display: inline-block; vertical-align: middle;" />
            <h1 style="color: #D4AF37; margin: 0; font-size: 24px; letter-spacing: 2px; font-family: 'Georgia', serif; text-transform: uppercase;">DAITRA COUTURE</h1>
            <p style="color: #ffffff; margin: 5px 0 0 0; font-size: 10px; text-transform: uppercase; letter-spacing: 2px; opacity: 0.8;">${recipientType === 'customer' ? 'Order Confirmation' : 'Order Notification System'}</p>
          </div>
          
          <!-- Intro -->
          <div style="padding: 30px 30px 15px 30px;">
            ${introHtml}
          </div>

          <!-- Details -->
          <div style="margin: 0 30px 20px 30px; border: 1px solid #dddddd; background-color: #fafafa; border-radius: 4px; overflow: hidden;">
            <div style="background-color: #eeeeee; padding: 12px 15px; font-size: 12px; font-weight: bold; color: #333333; text-transform: uppercase; letter-spacing: 0.5px;">
              Order Information — ${escapeHtml(order.orderId)}
            </div>
            
            <div style="padding: 15px; display: table; width: 100%; box-sizing: border-box; border-bottom: 1px solid #dddddd;">
              <div style="display: table-cell; width: 50%; font-size: 12px; line-height: 1.5; color: #555555; vertical-align: top;">
                <strong style="color: #111111; display: block; margin-bottom: 4px;">Customer Information</strong>
                Name: ${escapeHtml(order.customerInfo.name)}<br>
                Phone: +91 ${escapeHtml(order.customerInfo.phone)}<br>
                Email: ${escapeHtml(order.customerInfo.email)}
              </div>
              <div style="display: table-cell; width: 50%; font-size: 12px; line-height: 1.5; color: #555555; vertical-align: top;">
                <strong style="color: #111111; display: block; margin-bottom: 4px;">Shipping Address</strong>
                Address: ${escapeHtml(order.customerInfo.address)}<br>
                City: ${escapeHtml(order.customerInfo.city)} — ${escapeHtml(order.customerInfo.pincode)}
              </div>
            </div>

            <!-- Items Table -->
            <table style="width: 100%; border-collapse: collapse; font-size: 12px;">
              <thead>
                <tr style="background-color: #f5f5f5; color: #333333; font-weight: bold;">
                  <th style="padding: 10px; text-align: left; border-bottom: 1px solid #dddddd;" colspan="2">Item Description</th>
                  <th style="padding: 10px; text-align: center; border-bottom: 1px solid #dddddd;">Size</th>
                  <th style="padding: 10px; text-align: center; border-bottom: 1px solid #dddddd;">Qty</th>
                  <th style="padding: 10px; text-align: right; border-bottom: 1px solid #dddddd;">Total Price</th>
                </tr>
              </thead>
              <tbody>
                ${itemsRows}
              </tbody>
            </table>

            <!-- Pricing summary -->
            <div style="padding: 15px; background-color: #fafafa; text-align: right; font-size: 12px;">
              <div style="margin-bottom: 6px; color: #666666;">
                Subtotal: <span style="font-weight: bold; color: #333333; margin-left: 10px;">₹${order.totals.subtotal.toLocaleString('en-IN')}</span>
              </div>
              ${order.totals.discountAmount > 0 ? `
                <div style="margin-bottom: 6px; color: #32CD32;">
                  Promo Discount: <span style="font-weight: bold; margin-left: 10px;">- ₹${order.totals.discountAmount.toLocaleString('en-IN')}</span>
                </div>
              ` : ''}
              <div style="margin-bottom: 6px; color: #666666;">
                Shipping: <span style="font-weight: bold; color: #D4AF37; margin-left: 10px;">FREE</span>
              </div>
              <div style="border-top: 1px solid #dddddd; padding-top: 8px; margin-top: 8px; font-size: 14px; font-weight: bold; color: #111111;">
                Grand Total: <span style="color: #D4AF37; margin-left: 10px;">₹${order.totals.finalTotal.toLocaleString('en-IN')}</span>
              </div>
            </div>
          </div>

          <!-- Payment Status Indicator -->
          ${isCancelled
            ? `
              <div style="margin: 20px 30px; padding: 15px; border-radius: 4px; font-size: 13px; text-align: center; background-color: rgba(220, 53, 69, 0.1); border: 1px solid #dc3545; color: #bd2130;">
                <strong>❌ ORDER CANCELLED</strong>
              </div>
            `
            : `
              <div style="margin: 20px 30px; padding: 15px; border-radius: 4px; font-size: 13px; text-align: center; ${
                isOnline 
                  ? 'background-color: rgba(50, 205, 50, 0.1); border: 1px solid #32CD32; color: #228B22;' 
                  : 'background-color: rgba(212, 175, 55, 0.1); border: 1px solid #AA7C11; color: #8A6D0F;'
              }">
                ${isOnline 
                  ? `<strong>✓ PAYMENT SECURED ONLINE</strong> via ${escapeHtml(order.paymentType)}` 
                  : `<strong>⚠ CASH ON DELIVERY (COD) REQUESTED</strong> — Collect ₹${order.totals.finalTotal.toLocaleString('en-IN')} in cash.`
                }
              </div>
            `
          }

          ${ctaHtml}

          <!-- Footer -->
          <div style="padding: 20px 30px; border-top: 1px solid #eeeeee; text-align: center; font-size: 11px; color: #888888;">
            <p style="margin: 0 0 5px 0; line-height: 1.4;">${recipientType === 'customer' ? 'Thank you for choosing DAITRA. We hope to serve you again soon!' : 'This is an automated transactional notification sent from your store\'s web API. Please verify details and prepare the catalog shipment.'}</p>
            <strong>DAITRA Couture — Ahmedabad, Gujarat</strong>
          </div>
        </div>
      </body>
      </html>
    `;

    const requestBody = {
      sender: { name: 'Yaksh Barot', email: 'yakshbarot597@gmail.com' },
      to: [{ email: targetEmail, name: targetName }],
      subject: subject,
      htmlContent: htmlContent
    };

    const response = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'accept': 'application/json',
        'api-key': apiKey,
        'content-type': 'application/json'
      },
      body: JSON.stringify(requestBody)
    });

    const data = await response.json();
    if (response.ok) {
      return res.status(200).json({ success: true, messageId: data.messageId });
    } else {
      return res.status(response.status).json({ success: false, error: data.message || 'Unknown Brevo API error' });
    }
  } catch (error) {
    console.error('Server send-email error:', error);
    return res.status(500).json({ success: false, error: error.message });
  }
});


// POST endpoint to process Razorpay refunds
app.post('/api/refund', rateLimit('refund', 10, 60 * 60 * 1000), async (req, res) => {
  try {
    const { paymentId, amount, orderId } = req.body || {};
    // A valid Google sign-in is required before anything else. Authorization
    // (admin, or the verified payer of this exact payment) is checked below
    // once Razorpay's own payment record is loaded. This endpoint is used by
    // customer order cancellation, so payer-verified refunds stay possible
    // while strangers holding only a payment ID are locked out.
    const user = await verifyGoogleUser(req);
    if (!user) {
      return res.status(401).json({ success: false, error: 'Sign in with Google to request a refund.' });
    }
    if (!paymentId || !/^pay_[A-Za-z0-9]{6,64}$/.test(String(paymentId))) {
      return res.status(400).json({ success: false, error: 'A valid payment ID is required.' });
    }
    if (orderId !== undefined && !/^[A-Za-z0-9-]{3,32}$/.test(String(orderId))) {
      return res.status(400).json({ success: false, error: 'Invalid order ID.' });
    }
    if (amount !== undefined && (!Number.isFinite(Number(amount)) || Number(amount) <= 0)) {
      return res.status(400).json({ success: false, error: 'Invalid refund amount.' });
    }

    const keyId = process.env.RAZORPAY_KEY_ID;
    const keySecret = process.env.RAZORPAY_KEY_SECRET;
    if (!keyId || !keySecret) {
      return res.status(500).json({ success: false, error: 'Razorpay is not configured on the server.' });
    }
    const authString = Buffer.from(`${keyId}:${keySecret}`).toString('base64');


    // 1. Fetch payment details from Razorpay to check its status
    const statusRes = await fetch(`https://api.razorpay.com/v1/payments/${paymentId}`, {
      method: 'GET',
      headers: {
        'Authorization': `Basic ${authString}`
      }
    });

    if (!statusRes.ok) {
      const errorData = await statusRes.json();
      console.error('Fetch payment details error from Razorpay:', errorData);
      return res.status(statusRes.status).json({
        success: false,
        error: errorData.error?.description || 'Failed to retrieve payment details from Razorpay.'
      });
    }

    const paymentInfo = await statusRes.json();

    // Authorize against Razorpay's record, not client claims: admins may
    // refund any payment; customers may refund only their own payment for
    // the matching order (payment notes carry the order ID from checkout).
    const isAdmin = ADMIN_EMAILS.has(user.email);
    const payerEmail = typeof paymentInfo.email === 'string' ? paymentInfo.email.toLowerCase() : '';
    const paymentOrderId = paymentInfo.notes?.order_id || '';
    const isVerifiedPayer = payerEmail && payerEmail === user.email &&
      orderId && paymentOrderId && String(paymentOrderId) === String(orderId);
    if (!isAdmin && !isVerifiedPayer) {
      return res.status(403).json({ success: false, error: 'You are not authorized to refund this payment.' });
    }
    // Never trust a client-supplied amount: refund only what remains of the
    // captured amount according to Razorpay.
    const capturedPaise = Number(paymentInfo.amount) || 0;
    const alreadyRefundedPaise = Number(paymentInfo.amount_refunded) || 0;
    const remainingPaise = capturedPaise - alreadyRefundedPaise;
    if (amount !== undefined && Math.round(Number(amount) * 100) > capturedPaise) {
      return res.status(400).json({ success: false, error: 'Refund amount exceeds the captured payment.' });
    }
    if (remainingPaise <= 0) {
      return res.status(200).json({
        success: true,
        message: 'Payment has already been refunded.',
        refund: { id: 'already_refunded' }
      });
    }

    // 2. If the payment is only 'authorized', capture it first
    if (paymentInfo.status === 'authorized') {
      console.log(`Payment is 'authorized'. Automatically capturing transaction before refunding...`);
      const captureRes = await fetch(`https://api.razorpay.com/v1/payments/${paymentId}/capture`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Basic ${authString}`
        },
        body: JSON.stringify({
          amount: paymentInfo.amount,
          currency: paymentInfo.currency || 'INR'
        })
      });

      if (!captureRes.ok) {
        const captureError = await captureRes.json();
        console.error('Automatic capture failed:', captureError);
        return res.status(captureRes.status).json({
          success: false,
          error: captureError.error?.description || 'Failed to capture the payment before refunding.'
        });
      }

      const captureData = await captureRes.json();
      console.log(`Payment successfully captured: ${captureData.status}`);
    } else if (paymentInfo.status === 'refunded') {
      return res.status(200).json({
        success: true,
        message: 'Payment has already been refunded.',
        refund: { id: 'already_refunded' }
      });
    } else if (paymentInfo.status !== 'captured') {
      return res.status(400).json({
        success: false,
        error: `Cannot refund payment in status: ${paymentInfo.status}. Only captured payments can be refunded.`
      });
    }

    // 3. Initiate the refund
    const refundBody = { amount: remainingPaise };
    if (orderId) {
      refundBody.notes = { order_id: orderId };
      refundBody.receipt = `refund_${orderId}`;
    }

    const headers = {
      'Content-Type': 'application/json',
      'Authorization': `Basic ${authString}`
    };

    if (orderId) {
      headers['X-Refund-Idempotency'] = `refund_${orderId}`;
    }


    const response = await fetch(`https://api.razorpay.com/v1/payments/${paymentId}/refund`, {
      method: 'POST',
      headers: headers,
      body: JSON.stringify(refundBody)
    });

    const data = await response.json();
    
    if (response.ok) {
      console.log(`Refund successfully processed by Razorpay. Refund ID: ${data.id}`);
      return res.status(200).json({ success: true, refund: data });
    } else {
      console.error('Razorpay Refund API error response:', data);
      return res.status(response.status).json({ 
        success: false, 
        error: data.error?.description || 'Razorpay API returned an error' 
      });
    }
  } catch (error) {
    console.error('Server /api/refund exception:', error);
    return res.status(500).json({ success: false, error: error.message });
  }
});

// POST endpoint for admin media uploads (product images / videos).
// Admin-only (Google-verified), type-checked by magic bytes, size-capped,
// and stored only in the configured Supabase bucket — no public fallback.
const UPLOAD_TYPES = [
  { ext: 'jpg', mime: 'image/jpeg', kind: 'image', test: (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  { ext: 'png', mime: 'image/png', kind: 'image', test: (b) => b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) },
  { ext: 'webp', mime: 'image/webp', kind: 'image', test: (b) => b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP' },
  { ext: 'gif', mime: 'image/gif', kind: 'image', test: (b) => ['GIF87a', 'GIF89a'].includes(b.subarray(0, 6).toString()) },
  { ext: 'mp4', mime: 'video/mp4', kind: 'video', test: (b) => b.subarray(4, 8).toString() === 'ftyp' },
  { ext: 'webm', mime: 'video/webm', kind: 'video', test: (b) => b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3 }
];
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const MAX_VIDEO_BYTES = 25 * 1024 * 1024;

app.post(
  '/api/upload',
  rateLimit('upload', 60, 60 * 60 * 1000),
  requireAdmin,
  express.raw({ limit: '25mb', type: '*/*' }),
  async (req, res) => {
    try {
      if (!req.body || req.body.length === 0) {
        return res.status(400).json({ error: 'No file data received.' });
      }
      const detected = UPLOAD_TYPES.find((t) => req.body.length >= 12 && t.test(req.body));
      if (!detected) {
        return res.status(415).json({ error: 'Only JPG, PNG, WebP, GIF, MP4 or WebM files are allowed.' });
      }
      const sizeLimit = detected.kind === 'image' ? MAX_IMAGE_BYTES : MAX_VIDEO_BYTES;
      if (req.body.length > sizeLimit) {
        return res.status(413).json({
          error: `${detected.kind === 'image' ? 'Images' : 'Videos'} must be ${sizeLimit / (1024 * 1024)}MB or smaller.`
        });
      }

      const SUPABASE_URL = process.env.VITE_SUPABASE_URL || process.env.SUPABASE_URL || '';
      const SUPABASE_ANON_KEY = process.env.VITE_SUPABASE_ANON_KEY || process.env.SUPABASE_ANON_KEY || '';
      if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
        return res.status(503).json({ error: 'Upload storage is not configured on the server.' });
      }

      const rawName = String(req.query.filename || 'upload')
        .replace(/\.[^.]*$/, '')
        .replace(/[^A-Za-z0-9_-]+/g, '_')
        .slice(0, 60) || 'upload';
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
        body: req.body
      });

      if (!uploadRes.ok) {
        console.error('Supabase Storage upload failed with status:', uploadRes.status);
        return res.status(502).json({ error: 'Failed to upload file to online storage.' });
      }
      const publicUrl = `${SUPABASE_URL}/storage/v1/object/public/${bucketName}/${fileName}`;
      return res.json({ url: publicUrl });
    } catch (err) {
      console.error('Server upload API error:', err.message);
      return res.status(500).json({ error: 'Upload failed.' });
    }
  }
);

// ==========================================
// WHATSAPP CHATBOT API ENDPOINTS
// ==========================================

// Helper logic for responding to WhatsApp bot messages
const processBotReply = (userMessage) => {
  const text = (userMessage || '').trim().toLowerCase();

  if (text.includes('1') || text.includes('catalog') || text.includes('collection') || text.includes('kurta') || text.includes('gown') || text.includes('fusion') || text.includes('dress') || text.includes('shop')) {
    return `👗 *DAITRA COUTURE CATALOG* 💫\n\n` +
           `Explore our handcrafted traditional women's wear collections:\n\n` +
           `✨ *Navy Sunflower Midi Dress*\n   Price: ₹1,899 | Sizes: S, M, L, XL, XXL\n\n` +
           `✨ *Midnight Navy Zari Anarkali Gown*\n   Price: ₹4,999 | Sizes: S, M, L, XL, XXL\n\n` +
           `✨ *Sage Green Embroidered Coord Set*\n   Price: ₹2,799 | Sizes: S, M, L, XL\n\n` +
           `🛍️ *Browse Full Website:* https://daitra-clothing-collection.onrender.com/#/shop\n\n` +
           `Reply with *MENU* for main options.`;
  }

  if (text.includes('2') || text.includes('track') || text.match(/dai-\d+/i) || text.match(/\b\d{6}\b/)) {
    const orderIdMatch = text.match(/dai-\d+/i) || text.match(/\b\d{6}\b/);
    if (orderIdMatch) {
      const rawId = orderIdMatch[0].toUpperCase();
      const queriedId = rawId.startsWith('DAI-') ? rawId : `DAI-${rawId}`;
      return `📦 *ORDER STATUS FOR ${queriedId}*\n\n` +
             `*Status:* Dispatched 🚚\n` +
             `*Carrier:* Bluedart Express\n` +
             `*Estimated Delivery:* 3 to 5 Business Days\n\n` +
             `🚚 *Tracking Link:* https://daitra-clothing-collection.onrender.com/#/track/${queriedId}\n\n` +
             `Reply *SUPPORT* to talk with boutique manager.`;
    }
    return `📦 *DAITRA Order Tracking*\n\nPlease reply with your 6-digit Order ID.\n*Example:* \`DAI-849201\` or \`Track DAI-849201\``;
  }

  if (text.includes('3') || text.includes('boutique') || text.includes('location') || text.includes('address') || text.includes('store') || text.includes('ahmedabad') || text.includes('chandkheda')) {
    return `📍 *DAITRA DESIGNER BOUTIQUE*\n\n` +
           `*Address:* Shop #4, Devnandan Heights, Near Tapovan Circle, Chandkheda, Ahmedabad, Gujarat - 382424 🇮🇳\n\n` +
           `⏰ *Opening Hours:* 10:00 AM – 9:00 PM (Open 7 Days)\n` +
           `📞 *Contact:* +91 84694 41014\n\n` +
           `🗺️ *Google Maps:* https://maps.google.com/?q=Chandkheda+Ahmedabad\n\n` +
           `Visit us for custom fitting, bridal trousseau consultation, and exclusive fabric previews! ✨`;
  }

  if (text.includes('4') || text.includes('offer') || text.includes('coupon') || text.includes('promo') || text.includes('discount')) {
    return `🏷️ *DAITRA EXCLUSIVE OFFERS* 🎉\n\n` +
           `🎁 *FIRST PURCHASE DISCOUNT*\n` +
           `Use Code: *WELCOME10* for *10% OFF* your first order!\n\n` +
           `✨ *FREE GIFT BOX*\n` +
           `Get a *Free Handcrafted Silk Scrunchie & Gift Box* on all orders above ₹5,000!\n\n` +
           `🚚 *Free Shipping PAN India & COD Available!*`;
  }

  if (text.includes('5') || text.includes('size') || text.includes('chart') || text.includes('fit') || text.includes('measurement')) {
    return `📏 *DAITRA SIZE GUIDE (Inches)*\n\n` +
           `• *S (36):* Chest 36" | Waist 32" | Hip 39"\n` +
           `• *M (38):* Chest 38" | Waist 34" | Hip 41"\n` +
           `• *L (40):* Chest 40" | Waist 36" | Hip 43"\n` +
           `• *XL (42):* Chest 42" | Waist 38" | Hip 45"\n` +
           `• *XXL (44):* Chest 44" | Waist 40" | Hip 47"\n\n` +
           `All sizes crafted according to standard Indian boutique fitting. Custom tailoring available at boutique!`;
  }

  if (text.includes('6') || text.includes('support') || text.includes('owner') || text.includes('agent') || text.includes('human') || text.includes('help')) {
    return `📞 *DAITRA CUSTOMER CARE*\n\n` +
           `Would you like to speak directly with our boutique founder?\n\n` +
           `💬 *WhatsApp Direct Chat:* https://wa.me/918469441014\n` +
           `📧 *Email Support:* yakshbarot597@gmail.com\n\n` +
           `Our manager will reply to your message within 15 minutes!`;
  }

  return `Hello! Welcome to *DAITRA Couture* ✨\n` +
         `_When Tradition Meets Grace_\n\n` +
         `How can I help you today? Please reply with a number or keyword:\n\n` +
         `1️⃣ *Catalog* — Browse Kurtas, Gowns & Fusion Wear 👗\n` +
         `2️⃣ *Track [Order ID]* — Track your order details (e.g. DAI-849201) 📦\n` +
         `3️⃣ *Boutique* — Store address & hours in Ahmedabad 📍\n` +
         `4️⃣ *Offers* — Get 10% OFF discount coupon code 🏷️\n` +
         `5️⃣ *Size Guide* — View Indian measurement chart 📏\n` +
         `6️⃣ *Support* — Speak directly with boutique owner 💬\n\n` +
         `_Type any number (1-6) or your question below!_`;
};

// Meta WhatsApp Cloud API Configurations
const META_WHATSAPP_TOKEN = process.env.WHATSAPP_TOKEN;
const META_PHONE_NUMBER_ID = process.env.WHATSAPP_PHONE_NUMBER_ID;
const META_BUSINESS_ACCOUNT_ID = process.env.WHATSAPP_BUSINESS_ACCOUNT_ID;

// Helper function to send messages via Meta WhatsApp Cloud API
async function sendMetaWhatsAppMessage(toPhone, textBody) {
  try {
    if (!META_WHATSAPP_TOKEN || !META_PHONE_NUMBER_ID) {
      console.error('[Meta WhatsApp Send Error]: WhatsApp is not configured on the server.');
      return undefined;
    }
    const url = `https://graph.facebook.com/v19.0/${META_PHONE_NUMBER_ID}/messages`;
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${META_WHATSAPP_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        messaging_product: 'whatsapp',
        recipient_type: 'individual',
        to: toPhone,
        type: 'text',
        text: {
          preview_url: true,
          body: textBody
        }
      })
    });

    const data = await response.json();
    console.log(`[Meta WhatsApp API Response]:`, JSON.stringify(data));
    return data;
  } catch (err) {
    console.error(`[Meta WhatsApp Send Error]:`, err);
  }
}

// 1. Interactive Chatbot Simulator API for Website Widget
app.post('/api/whatsapp/chat', rateLimit('chat', 60, 10 * 60 * 1000), (req, res) => {
  try {
    const message = typeof req.body?.message === 'string' ? req.body.message.slice(0, 500) : '';
    const botReply = processBotReply(message);
    res.json({ success: true, reply: botReply, timestamp: new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' }) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Meta WhatsApp Cloud API Webhook Verification (GET)
// Requires the exact WHATSAPP_VERIFY_TOKEN configured in the Meta dashboard.
app.get('/api/whatsapp/webhook', (req, res) => {
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];
  const verifyToken = process.env.WHATSAPP_VERIFY_TOKEN || '';

  const tokenMatches = verifyToken && typeof token === 'string' &&
    token.length === verifyToken.length &&
    crypto.timingSafeEqual(Buffer.from(token), Buffer.from(verifyToken));

  if (mode === 'subscribe' && challenge && tokenMatches) {
    return res.status(200).send(challenge);
  }
  console.warn('Meta WhatsApp Webhook Verification Failed.');
  return res.sendStatus(403);
});

// 3. Meta / Twilio WhatsApp Webhook Event Handler (POST)
app.post('/api/whatsapp/webhook', rateLimit('webhook', 300, 10 * 60 * 1000), async (req, res) => {
  try {
    // If WHATSAPP_APP_SECRET is configured, require Meta's HMAC signature.
    const appSecret = process.env.WHATSAPP_APP_SECRET;
    if (appSecret) {
      const signature = req.headers['x-hub-signature-256'] || '';
      const expected = 'sha256=' + crypto
        .createHmac('sha256', appSecret)
        .update(req.rawBody || Buffer.from(JSON.stringify(req.body || {})))
        .digest('hex');
      const valid = signature.length === expected.length &&
        crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
      if (!valid) return res.sendStatus(403);
    }
    const body = req.body || {};
    let userMsg = '';
    let fromPhone = '';

    // Handle Meta WhatsApp Cloud API Format
    if (body.entry && body.entry[0]?.changes[0]?.value?.messages[0]) {
      const msgObj = body.entry[0].changes[0].value.messages[0];
      userMsg = msgObj.text?.body || '';
      fromPhone = msgObj.from || '';

      if (userMsg && fromPhone) {
        const replyText = processBotReply(userMsg);
        
        // Dispatch reply back via Meta Cloud API
        await sendMetaWhatsAppMessage(fromPhone, replyText);

        return res.status(200).json({ status: 'success', from: fromPhone, reply: replyText });
      }
    } else if (body.Body) {
      // Handle Twilio WhatsApp Webhook Format
      userMsg = body.Body;
      fromPhone = body.From;
      const replyText = processBotReply(userMsg);
      return res.json({ status: 'success', from: fromPhone, reply: replyText });
    }

    res.status(200).json({ status: 'no_message_processed' });
  } catch (err) {
    console.error("[WhatsApp Webhook Error]:", err);
    res.status(500).json({ error: err.message });
  }
});

// Unknown API routes are JSON 404s, not the SPA shell.
app.use('/api', (req, res) => {
  res.status(404).json({ success: false, error: 'Not found.' });
});

// Fallback all other GET traffic to Vite's static index.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'dist', 'index.html'));
});

// JSON errors for malformed/oversized bodies instead of HTML stack pages.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ success: false, error: 'Request body too large.' });
  }
  if (err instanceof SyntaxError) {
    return res.status(400).json({ success: false, error: 'Invalid request body.' });
  }
  console.error('Unhandled server error:', err?.message);
  return res.status(500).json({ success: false, error: 'Server error.' });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
