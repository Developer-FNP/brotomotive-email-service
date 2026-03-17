const nodemailer = require("nodemailer");

// ✅ OPTIMIZATION: Create transporter OUTSIDE handler for connection reuse
// This persists across warm starts in serverless
const transporter = nodemailer.createTransport({
  host: "smtp.zoho.com",
  port: 587,
  secure: false, // STARTTLS — faster than port 465
  auth: {
    user: process.env.EMAIL_USER, // e.g. noreply@fnpautoparts.com
    pass: process.env.EMAIL_PASS, // Zoho app password
  },
  pool: false,
  connectionTimeout: 10000,
  greetingTimeout: 10000,
  socketTimeout: 15000,
});

// ✅ WHITELIST: Only allow requests from your domains
const allowedOrigins = [
  "https://autopartocean.com",
  "https://www.autopartocean.com",
  "https://brotomotiveparts.com",
  "https://www.brotomotiveparts.com",
  "https://fnpglobal.com",
  "https://www.fnpglobal.com",
  "https://fnpautoparts.com",
  "https://www.fnpautoparts.com",
  "https://praxxiiglobal.com",
  "https://www.praxxiiglobal.com",
  // Add your Railway backend URL
  process.env.BACKEND_URL,
  // Development
  process.env.NODE_ENV === "development" && "http://localhost:3000",
  process.env.NODE_ENV === "development" && "http://localhost:5000",
].filter(Boolean);

// ✅ RATE LIMITING: Simple in-memory rate limiting per IP
const rateLimits = new Map();

function checkRateLimit(ip) {
  const now = Date.now();
  const limit = rateLimits.get(ip) || { count: 0, resetTime: now + 60000 };

  if (now > limit.resetTime) {
    limit.count = 0;
    limit.resetTime = now + 60000;
  }

  limit.count++;
  rateLimits.set(ip, limit);

  // Cleanup old entries (prevent memory leak)
  if (rateLimits.size > 1000) {
    const oldestTime = now - 120000; // 2 minutes
    for (const [key, value] of rateLimits.entries()) {
      if (value.resetTime < oldestTime) {
        rateLimits.delete(key);
      }
    }
  }

  return limit.count <= 20; // 20 emails per minute per IP
}

module.exports = async (req, res) => {
  // ============================================
  // 1. CORS HEADERS WITH ORIGIN WHITELIST
  // ============================================
  const origin = req.headers.origin;

  if (allowedOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  } else if (process.env.NODE_ENV === "development") {
    // Allow all in development
    res.setHeader("Access-Control-Allow-Origin", "*");
  }

  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, x-api-key");
  res.setHeader("Access-Control-Allow-Credentials", "true");

  // Handle OPTIONS request (CORS preflight)
  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }

  // Only allow POST
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  // ============================================
  // 2. SECURITY: CHECK API KEY
  // ============================================
  const apiKey = req.headers["x-api-key"];
  if (!apiKey || apiKey !== process.env.API_SECRET) {
    console.warn("⚠️ Unauthorized access attempt");
    return res.status(401).json({ error: "Unauthorized" });
  }

  // ============================================
  // 3. RATE LIMITING
  // ============================================
  const clientIp =
    req.headers["x-forwarded-for"]?.split(",")[0] ||
    req.headers["x-real-ip"] ||
    "unknown";

  if (!checkRateLimit(clientIp)) {
    console.warn(`⚠️ Rate limit exceeded for IP: ${clientIp}`);
    return res.status(429).json({
      error: "Rate limit exceeded. Please try again later.",
    });
  }

  // ============================================
  // 4. VALIDATE REQUEST BODY
  // ✅ CRITICAL: Prevents crashes from malformed data
  // ============================================
  const { from, to, subject, text, html, replyTo } = req.body;

  if (!to || !subject || (!text && !html)) {
    console.error("❌ Missing required fields:", {
      to: !!to,
      subject: !!subject,
      text: !!text,
      html: !!html,
    });
    return res.status(400).json({
      error: "Missing required fields",
      required: ["to", "subject", "text or html"],
    });
  }

  // Email validation (basic)
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(to)) {
    console.error("❌ Invalid email address:", to);
    return res.status(400).json({ error: "Invalid recipient email address" });
  }

  // ============================================
  // 5. PREPARE MAIL OPTIONS
  // ============================================
  const mailOptions = {
    from: from || process.env.EMAIL_USER,
    to,
    subject,
    text,
    html,
    replyTo: replyTo || from,
  };

  // ============================================
  // 6. SEND EMAIL
  // ============================================
  try {
    console.log("📧 Sending email to:", to);

    const info = await transporter.sendMail(mailOptions);

    console.log("✅ Email sent:", {
      messageId: info.messageId,
      to: to,
      timestamp: new Date().toISOString(),
    });

    return res.status(200).json({
      success: true,
      messageId: info.messageId,
    });
  } catch (error) {
    console.error("❌ Email send failed:", {
      timestamp: new Date().toISOString(),
      to: to,
      error: error.message,
      code: error.code,
      // Only include stack trace in development
      stack: process.env.NODE_ENV === "development" ? error.stack : undefined,
    });

    return res.status(500).json({
      error: "Failed to send email",
      // Only expose detailed error in development
      message:
        process.env.NODE_ENV === "development"
          ? error.message
          : "Internal server error",
    });
  }
};
