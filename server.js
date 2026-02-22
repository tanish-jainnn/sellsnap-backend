/**
 * ════════════════════════════════════════════════════════════
 *  SellSnap — server.js
 *  Production-ready Node.js + Express backend
 *
 *  ❌ NO image stored on disk
 *  ❌ NO image stored in DB
 *  ✅ Memory-only processing via Sharp
 *  ✅ Buffers destroyed after response
 *  ✅ 20 real generated image variants per upload:
 *       6  × White border (no stickers)
 *       6  × Colored border (no stickers)
 *       4  × White border + stickers
 *       4  × Sticker only (no border)
 * ════════════════════════════════════════════════════════════
 */

"use strict";

require("dotenv").config();

const express    = require("express");
const mongoose   = require("mongoose");
const cors       = require("cors");
const bcrypt     = require("bcryptjs");
const jwt        = require("jsonwebtoken");
const multer     = require("multer");
const sharp      = require("sharp");
const Razorpay   = require("razorpay");
const crypto     = require("crypto");
const nodemailer = require("nodemailer");
const rateLimit  = require("express-rate-limit");
const zlib       = require("zlib");
const path       = require("path");
const fs         = require("fs");

const app = express();

// ────────────────────────────────────────────────────────────
// ENV VALIDATION
// ────────────────────────────────────────────────────────────
const REQUIRED_ENV = ["MONGODB_URI", "JWT_SECRET", "RAZORPAY_KEY_ID", "RAZORPAY_KEY_SECRET"];
REQUIRED_ENV.forEach(k => {
  if (!process.env[k]) {
    console.error(`❌ Missing required env var: ${k}`);
    process.exit(1);
  }
});

// ────────────────────────────────────────────────────────────
// MIDDLEWARE
// ────────────────────────────────────────────────────────────
const allowedOrigins = process.env.FRONTEND_URL.split(",");

app.use(
  cors({
    origin: function (origin, callback) {

      // allow Postman / server-to-server requests
      if (!origin) return callback(null, true);

      if (allowedOrigins.includes(origin)) {
        return callback(null, true);
      } else {
        return callback(new Error("CORS not allowed for this origin: " + origin));
      }
    },
    credentials: true,
  })
);
app.use(cors({
  origin: process.env.FRONTEND_URL || "http://localhost:5173",
  credentials: true,
}));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
}));

// ────────────────────────────────────────────────────────────
// MULTER — MEMORY ONLY (zero disk writes)
// ────────────────────────────────────────────────────────────
const ALLOWED_MIME = new Set(["image/jpeg", "image/png", "image/webp", "image/heic", "image/heif"]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 }, // 10 MB
  fileFilter: (_req, file, cb) => {
    ALLOWED_MIME.has(file.mimetype)
      ? cb(null, true)
      : cb(new Error("INVALID_FILE_TYPE"));
  },
});

// ────────────────────────────────────────────────────────────
// MONGOOSE MODELS
// ────────────────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  name:     { type: String, required: true, trim: true, maxlength: 80 },
  email:    { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  credits:  { type: Number, default: 5, min: 0 },
  plan:     { type: String, enum: ["Free", "Starter", "Pro", "Business"], default: "Free" },
}, { timestamps: true });

const paymentSchema = new mongoose.Schema({
  userId:            { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  razorpayOrderId:   { type: String },
  razorpayPaymentId: { type: String, sparse: true },
  plan:              { type: String, required: true },
  amount:            { type: Number, required: true },
  status:            { type: String, enum: ["pending", "success", "failed"], default: "pending" },
}, { timestamps: true });

const creditUsageSchema = new mongoose.Schema({
  userId:      { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  creditsUsed: { type: Number, default: 1 },
  date:        { type: Date, default: Date.now },
});

const User        = mongoose.model("User",        userSchema);
const Payment     = mongoose.model("Payment",     paymentSchema);
const CreditUsage = mongoose.model("CreditUsage", creditUsageSchema);

// ────────────────────────────────────────────────────────────
// RAZORPAY
// ────────────────────────────────────────────────────────────
const razorpay = new Razorpay({
  key_id:     process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET,
});

const PLAN_CREDITS = { Starter: 50, Pro: 150, Business: 500 };
const PLAN_PRICES  = { Starter: 29900, Pro: 79900, Business: 199900 }; // paise

// ────────────────────────────────────────────────────────────
// NODEMAILER
// ────────────────────────────────────────────────────────────
const mailer = nodemailer.createTransport({
  host:   process.env.MAIL_HOST || "smtp.gmail.com",
  port:   parseInt(process.env.MAIL_PORT || "587"),
  secure: parseInt(process.env.MAIL_PORT || "587") === 465,
  auth: { user: process.env.MAIL_USER, pass: process.env.MAIL_PASS },
});

// ────────────────────────────────────────────────────────────
// HELPERS
// ────────────────────────────────────────────────────────────
const validateEmail = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const sanitize      = s => String(s).replace(/[<>&"']/g, "").slice(0, 500);

function makeToken(userId) {
  return jwt.sign({ userId }, process.env.JWT_SECRET, { expiresIn: "30d" });
}
function safeUser(u) {
  return { _id: u._id, name: u.name, email: u.email, credits: u.credits, plan: u.plan };
}
function randInt(min, max)    { return Math.floor(Math.random() * (max - min + 1)) + min; }
function randFloat(min, max)  { return Math.random() * (max - min) + min; }
function pickRand(arr)        { return arr[Math.floor(Math.random() * arr.length)]; }

// ────────────────────────────────────────────────────────────
// AUTH MIDDLEWARE
// ────────────────────────────────────────────────────────────
function auth(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Unauthorized — no token." });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired token." });
  }
}

// ────────────────────────────────────────────────────────────
// RATE LIMITERS
// ────────────────────────────────────────────────────────────
const authLimiter     = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });
const generateLimiter = rateLimit({ windowMs:       60 * 1000, max: 5  });
const contactLimiter  = rateLimit({ windowMs: 60 * 60 * 1000, max: 5  });

// ════════════════════════════════════════════════════════════
// IMAGE GENERATION ENGINE
// ════════════════════════════════════════════════════════════

const CANVAS  = 800; // Final output canvas size
const CONTENT = 560; // Max product area (70% of canvas — ensures clean margins)

// ─── BORDER CONFIGS ─────────────────────────────────────────

// 6 white border variations (different thickness + padding = catalog/polaroid feel)
const WHITE_BORDERS = [
  { thickness: 6,  padding: 14 },
  { thickness: 10, padding: 20 },
  { thickness: 14, padding: 28 },
  { thickness: 18, padding: 34 },
  { thickness: 22, padding: 42 },
  { thickness: 28, padding: 52 },
];

// 6 colored border variations — brand-friendly palette
const COLORED_BORDERS = [
  { thickness: 6,  padding: 14, color: "#E53935" }, // red
  { thickness: 10, padding: 20, color: "#F57C00" }, // orange
  { thickness: 14, padding: 28, color: "#1976D2" }, // blue
  { thickness: 18, padding: 34, color: "#388E3C" }, // green
  { thickness: 22, padding: 42, color: "#7B1FA2" }, // purple
  { thickness: 28, padding: 52, color: "#00838F" }, // teal
];

// Neutral background variants
const BACKGROUNDS = [
  { r: 255, g: 255, b: 255 }, // pure white
  { r: 247, g: 247, b: 247 }, // near white
  { r: 252, g: 250, b: 245 }, // warm white
  { r: 245, g: 250, b: 255 }, // cool white
  { r: 250, g: 250, b: 250 }, // soft grey
  { r: 255, g: 252, b: 252 }, // rosy white
];

// ─── SVG BORDER OVERLAY ─────────────────────────────────────
function makeBorderSvg(thickness, color) {
  const half = thickness / 2;
  return `<svg width="${CANVAS}" height="${CANVAS}" xmlns="http://www.w3.org/2000/svg">
    <rect x="${half}" y="${half}"
          width="${CANVAS - thickness}" height="${CANVAS - thickness}"
          fill="none" stroke="${color}" stroke-width="${thickness}"/>
  </svg>`;
}

// ─── STICKER DEFINITIONS ────────────────────────────────────
// These are SVG-based fallback stickers.
// To use custom PNG stickers, place them in STICKER_DIR and they'll be loaded automatically.
const STICKER_DIR = process.env.STICKER_DIR || path.join(__dirname, "stickers");

// Built-in SVG stickers (used when no PNG stickers directory is found)
const BUILTIN_STICKERS = [
  `<svg width="120" height="120" xmlns="http://www.w3.org/2000/svg">
    <circle cx="60" cy="60" r="55" fill="#FF5722" opacity="0.93"/>
    <text x="60" y="48" text-anchor="middle" font-size="17" fill="white" font-family="Arial" font-weight="bold">BEST</text>
    <text x="60" y="70" text-anchor="middle" font-size="17" fill="white" font-family="Arial" font-weight="bold">SELLER</text>
  </svg>`,

  `<svg width="110" height="110" xmlns="http://www.w3.org/2000/svg">
    <rect x="4" y="4" width="102" height="102" rx="14" fill="#FFC107" opacity="0.93"/>
    <text x="55" y="44" text-anchor="middle" font-size="15" fill="#333" font-family="Arial" font-weight="bold">NEW</text>
    <text x="55" y="66" text-anchor="middle" font-size="15" fill="#333" font-family="Arial" font-weight="bold">ARRIVAL</text>
  </svg>`,

  `<svg width="140" height="56" xmlns="http://www.w3.org/2000/svg">
    <rect x="2" y="2" width="136" height="52" rx="26" fill="#4CAF50" opacity="0.93"/>
    <text x="70" y="34" text-anchor="middle" font-size="18" fill="white" font-family="Arial" font-weight="bold">SALE 50% OFF</text>
  </svg>`,

  `<svg width="110" height="110" xmlns="http://www.w3.org/2000/svg">
    <polygon points="55,6 67,38 102,38 74,58 85,90 55,72 25,90 36,58 8,38 43,38" fill="#FF9800" opacity="0.93"/>
    <text x="55" y="60" text-anchor="middle" font-size="13" fill="white" font-family="Arial" font-weight="bold">TOP PICK</text>
  </svg>`,

  `<svg width="130" height="52" xmlns="http://www.w3.org/2000/svg">
    <rect x="2" y="2" width="126" height="48" rx="10" fill="#E53935" opacity="0.93"/>
    <text x="65" y="33" text-anchor="middle" font-size="17" fill="white" font-family="Arial" font-weight="bold">HOT DEAL 🔥</text>
  </svg>`,

  `<svg width="120" height="120" xmlns="http://www.w3.org/2000/svg">
    <circle cx="60" cy="60" r="55" fill="#2196F3" opacity="0.93"/>
    <text x="60" y="48" text-anchor="middle" font-size="15" fill="white" font-family="Arial" font-weight="bold">FREE</text>
    <text x="60" y="68" text-anchor="middle" font-size="15" fill="white" font-family="Arial" font-weight="bold">SHIPPING</text>
  </svg>`,

  `<svg width="130" height="52" xmlns="http://www.w3.org/2000/svg">
    <rect x="2" y="2" width="126" height="48" rx="24" fill="#9C27B0" opacity="0.93"/>
    <text x="65" y="32" text-anchor="middle" font-size="16" fill="white" font-family="Arial" font-weight="bold">TRENDING ✨</text>
  </svg>`,

  `<svg width="110" height="110" xmlns="http://www.w3.org/2000/svg">
    <rect x="4" y="4" width="102" height="102" rx="14" fill="#FF5722" opacity="0.93"/>
    <text x="55" y="44" text-anchor="middle" font-size="14" fill="white" font-family="Arial" font-weight="bold">MEESHO</text>
    <text x="55" y="66" text-anchor="middle" font-size="14" fill="white" font-family="Arial" font-weight="bold">SPECIAL</text>
  </svg>`,
];

// ─── LOAD STICKER BUFFERS ────────────────────────────────────
async function loadStickers() {
  // Try to load custom PNG stickers from STICKER_DIR first
  if (fs.existsSync(STICKER_DIR)) {
    const files = fs.readdirSync(STICKER_DIR).filter(f => /\.(png|webp)$/i.test(f));
    if (files.length > 0) {
      console.log(`✅ Loaded ${files.length} custom stickers from ${STICKER_DIR}`);
      return files.map(f => ({ type: "file", path: path.join(STICKER_DIR, f) }));
    }
  }
  // Fallback to built-in SVG stickers
  console.log("ℹ️  Using built-in SVG stickers (place PNG files in ./stickers/ for custom stickers)");
  return BUILTIN_STICKERS.map((svg, i) => ({ type: "svg", svg }));
}

let STICKER_POOL = null; // cached after first load

// ─── RENDER ONE STICKER ──────────────────────────────────────
async function renderSticker(stickerDef) {
  const scale    = randFloat(0.75, 1.35);
  const rotation = randInt(-35, 35);
  const BASE_SIZE = 110;

  let inputBuf;
  if (stickerDef.type === "svg") {
    inputBuf = Buffer.from(stickerDef.svg);
  } else {
    inputBuf = fs.readFileSync(stickerDef.path);
  }

  return sharp(inputBuf)
    .resize(
      Math.round(BASE_SIZE * scale),
      Math.round(BASE_SIZE * scale),
      { fit: "contain", background: { r: 0, g: 0, b: 0, alpha: 0 } }
    )
    .rotate(rotation, { background: { r: 0, g: 0, b: 0, alpha: 0 } })
    .png()
    .toBuffer();
}

// ─── ADD STICKERS TO CANVAS ──────────────────────────────────
// Stickers are placed in random corner zones so they don't completely
// cover the product. The product's bounding box is used to bias placement.
async function compositeStickers(basePngBuf, productBox, count) {
  if (!STICKER_POOL) STICKER_POOL = await loadStickers();

  // Shuffle pool, pick `count` unique stickers
  const shuffled = [...STICKER_POOL].sort(() => Math.random() - 0.5);
  const chosen   = shuffled.slice(0, Math.min(count, shuffled.length));

  const composites = [];

  for (const def of chosen) {
    const stickerBuf = await renderSticker(def);
    const meta       = await sharp(stickerBuf).metadata();
    const sw = meta.width;
    const sh = meta.height;

    // Four possible corner zones (outside or near edge of product)
    const margin = 8;
    const zones = [
      // top-left corner
      { left: randInt(margin, Math.max(margin + 1, productBox.x - sw + 30)), top: randInt(margin, Math.max(margin + 1, productBox.y - sh + 30)) },
      // top-right corner
      { left: randInt(Math.min(CANVAS - sw - margin, productBox.x + productBox.w - 30), CANVAS - sw - margin), top: randInt(margin, Math.max(margin + 1, productBox.y - sh + 30)) },
      // bottom-left corner
      { left: randInt(margin, Math.max(margin + 1, productBox.x - sw + 30)), top: randInt(Math.min(CANVAS - sh - margin, productBox.y + productBox.h - 30), CANVAS - sh - margin) },
      // bottom-right corner
      { left: randInt(Math.min(CANVAS - sw - margin, productBox.x + productBox.w - 30), CANVAS - sw - margin), top: randInt(Math.min(CANVAS - sh - margin, productBox.y + productBox.h - 30), CANVAS - sh - margin) },
    ].filter(z => z.left >= 0 && z.top >= 0 && z.left + sw <= CANVAS && z.top + sh <= CANVAS);

    if (zones.length === 0) continue;

    const zone = pickRand(zones);
    composites.push({ input: stickerBuf, left: Math.round(zone.left), top: Math.round(zone.top), blend: "over" });
  }

  if (composites.length === 0) return basePngBuf;
  return sharp(basePngBuf).composite(composites).png().toBuffer();
}

// ─── PLACE PRODUCT ON BACKGROUND ────────────────────────────
async function buildBase(rawBuf, bgColor, contentSize) {
  const resized = await sharp(rawBuf)
    .resize(contentSize, contentSize, { fit: "inside", withoutEnlargement: false })
    .png()
    .toBuffer();

  const { width: pW, height: pH } = await sharp(resized).metadata();
  const left = Math.floor((CANVAS - pW) / 2);
  const top  = Math.floor((CANVAS - pH) / 2);

  const bg = await sharp({
    create: { width: CANVAS, height: CANVAS, channels: 4, background: { ...bgColor, alpha: 1 } },
  }).png().toBuffer();

  const withProduct = await sharp(bg)
    .composite([{ input: resized, left, top }])
    .png()
    .toBuffer();

  return { buf: withProduct, productBox: { x: left, y: top, w: pW, h: pH } };
}

// ─── APPLY BORDER SVG OVERLAY ────────────────────────────────
async function applyBorder(pngBuf, thickness, color) {
  const svg = makeBorderSvg(thickness, color);
  return sharp(pngBuf)
    .composite([{ input: Buffer.from(svg), top: 0, left: 0 }])
    .png()
    .toBuffer();
}

// ─── FINALIZE TO JPEG ────────────────────────────────────────
async function toJpeg(pngBuf) {
  return sharp(pngBuf).jpeg({ quality: 90 }).toBuffer();
}

// ────────────────────────────────────────────────────────────
// MAIN: generate20
// Returns array of { name, data: Buffer }
// ────────────────────────────────────────────────────────────
async function generate20(rawBuf) {
  const variants = [];

  // ── GROUP 1: 6 × WHITE BORDER — no stickers ─────────────
  // Different border thickness and padding = distinct catalog/polaroid look
  for (let i = 0; i < 6; i++) {
    const cfg         = WHITE_BORDERS[i];
    const contentSize = CONTENT - cfg.padding * 2;
    const bg          = BACKGROUNDS[i % BACKGROUNDS.length];

    const { buf }  = await buildBase(rawBuf, bg, contentSize);
    const bordered = await applyBorder(buf, cfg.thickness, "#FFFFFF");
    const jpeg     = await toJpeg(bordered);

    variants.push({
      name: `sellsnap_${pad(variants.length + 1)}_white_border_v${i + 1}_800x800.jpg`,
      data: jpeg,
    });
  }

  // ── GROUP 2: 6 × COLORED BORDER — no stickers ───────────
  // Each image gets a different brand color border + varying thickness
  for (let i = 0; i < 6; i++) {
    const cfg         = COLORED_BORDERS[i];
    const contentSize = CONTENT - cfg.padding * 2;
    const bg          = BACKGROUNDS[(i + 1) % BACKGROUNDS.length];

    const { buf }  = await buildBase(rawBuf, bg, contentSize);
    const bordered = await applyBorder(buf, cfg.thickness, cfg.color);
    const jpeg     = await toJpeg(bordered);

    variants.push({
      name: `sellsnap_${pad(variants.length + 1)}_color_border_v${i + 1}_800x800.jpg`,
      data: jpeg,
    });
  }

  // ── GROUP 3: 4 × WHITE BORDER + STICKERS ────────────────
  // Sticker count and positions are randomized per image
  const borderStickerCfgs = [WHITE_BORDERS[0], WHITE_BORDERS[2], WHITE_BORDERS[4], WHITE_BORDERS[1]];
  const borderStickerBGs  = [BACKGROUNDS[0], BACKGROUNDS[1], BACKGROUNDS[2], BACKGROUNDS[3]];

  for (let i = 0; i < 4; i++) {
    const cfg         = borderStickerCfgs[i];
    const contentSize = CONTENT - cfg.padding * 2;
    const bg          = borderStickerBGs[i];

    const { buf, productBox } = await buildBase(rawBuf, bg, contentSize);
    const bordered  = await applyBorder(buf, cfg.thickness, "#FFFFFF");
    const stickered = await compositeStickers(bordered, productBox, randInt(2, 3));
    const jpeg      = await toJpeg(stickered);

    variants.push({
      name: `sellsnap_${pad(variants.length + 1)}_border_sticker_v${i + 1}_800x800.jpg`,
      data: jpeg,
    });
  }

  // ── GROUP 4: 4 × STICKER ONLY — no border ───────────────
  // More stickers (2–4), fully random positions & rotations
  const stickerOnlyBGs = [BACKGROUNDS[0], BACKGROUNDS[2], BACKGROUNDS[4], BACKGROUNDS[1]];

  for (let i = 0; i < 4; i++) {
    const bg = stickerOnlyBGs[i];
    const { buf, productBox } = await buildBase(rawBuf, bg, CONTENT);
    const stickered = await compositeStickers(buf, productBox, randInt(2, 4));
    const jpeg      = await toJpeg(stickered);

    variants.push({
      name: `sellsnap_${pad(variants.length + 1)}_sticker_only_v${i + 1}_800x800.jpg`,
      data: jpeg,
    });
  }

  return variants; // always exactly 20
}

function pad(n) { return String(n).padStart(2, "0"); }

// ────────────────────────────────────────────────────────────
// PURE-NODE ZIP BUILDER (no archiver dependency)
// Implements the ZIP local file header + central directory spec
// ────────────────────────────────────────────────────────────
function buildZip(files) {
  // files: [{ name: string, data: Buffer }]
  const localHeaders  = [];
  const centralDirEntries = [];
  let localOffset = 0;

  for (const file of files) {
    const nameBytes  = Buffer.from(file.name, "utf8");
    const compressed = zlib.deflateRawSync(file.data, { level: 5 });
    const crc        = crc32(file.data);
    const modTime    = dosDateTime(new Date());

    // ── Local file header (30 bytes + filename) ──
    const local = Buffer.alloc(30 + nameBytes.length);
    local.writeUInt32LE(0x04034b50, 0);       // local file header signature
    local.writeUInt16LE(20, 4);                // version needed (2.0)
    local.writeUInt16LE(0x0800, 6);            // general purpose bit flag (UTF-8)
    local.writeUInt16LE(8, 8);                 // compression method: DEFLATE
    local.writeUInt16LE(modTime.time, 10);     // last mod file time
    local.writeUInt16LE(modTime.date, 12);     // last mod file date
    local.writeUInt32LE(crc, 14);              // CRC-32
    local.writeUInt32LE(compressed.length, 18); // compressed size
    local.writeUInt32LE(file.data.length, 22); // uncompressed size
    local.writeUInt16LE(nameBytes.length, 26); // filename length
    local.writeUInt16LE(0, 28);                // extra field length
    nameBytes.copy(local, 30);

    localHeaders.push(Buffer.concat([local, compressed]));

    // ── Central directory entry (46 bytes + filename) ──
    const central = Buffer.alloc(46 + nameBytes.length);
    central.writeUInt32LE(0x02014b50, 0);      // central file header signature
    central.writeUInt16LE(20, 4);              // version made by
    central.writeUInt16LE(20, 6);              // version needed
    central.writeUInt16LE(0x0800, 8);          // general purpose bit flag (UTF-8)
    central.writeUInt16LE(8, 10);              // compression method
    central.writeUInt16LE(modTime.time, 12);
    central.writeUInt16LE(modTime.date, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(file.data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt16LE(0, 30);              // extra field length
    central.writeUInt16LE(0, 32);              // file comment length
    central.writeUInt16LE(0, 34);              // disk number start
    central.writeUInt16LE(0, 36);              // internal file attributes
    central.writeUInt32LE(0, 38);              // external file attributes
    central.writeUInt32LE(localOffset, 42);    // relative offset of local header
    nameBytes.copy(central, 46);

    centralDirEntries.push(central);
    localOffset += 30 + nameBytes.length + compressed.length;
  }

  const centralDirBuf = Buffer.concat(centralDirEntries);

  // ── End of central directory record (22 bytes) ──
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);           // signature
  eocd.writeUInt16LE(0, 4);                     // disk number
  eocd.writeUInt16LE(0, 6);                     // disk with start of central dir
  eocd.writeUInt16LE(files.length, 8);          // entries on this disk
  eocd.writeUInt16LE(files.length, 10);         // total entries
  eocd.writeUInt32LE(centralDirBuf.length, 12); // size of central dir
  eocd.writeUInt32LE(localOffset, 16);          // offset of central dir
  eocd.writeUInt16LE(0, 20);                    // comment length

  return Buffer.concat([...localHeaders, centralDirBuf, eocd]);
}

function crc32(buf) {
  if (!crc32._table) {
    const t = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let j = 0; j < 8; j++) c = (c & 1) ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
      t[i] = c;
    }
    crc32._table = t;
  }
  let crc = 0xFFFFFFFF;
  for (const byte of buf) crc = crc32._table[(crc ^ byte) & 0xFF] ^ (crc >>> 8);
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

function dosDateTime(d) {
  return {
    time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
    date: ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate(),
  };
}

// ════════════════════════════════════════════════════════════
// ROUTES
// ════════════════════════════════════════════════════════════

// ── Health ───────────────────────────────────────────────────
app.get("/health", (_req, res) => res.json({ status: "ok", ts: new Date() }));

// ── Signup ───────────────────────────────────────────────────
app.post("/auth/signup", authLimiter, async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name?.trim() || !email || !password)
      return res.status(400).json({ message: "All fields are required." });
    if (!validateEmail(email))
      return res.status(400).json({ message: "Invalid email address." });
    if (password.length < 6)
      return res.status(400).json({ message: "Password must be at least 6 characters." });
    if (await User.exists({ email: email.toLowerCase() }))
      return res.status(409).json({ message: "This email is already registered." });

    const hashed = await bcrypt.hash(password, 12);
    const user   = await User.create({ name: name.trim(), email, password: hashed });
    res.status(201).json({ token: makeToken(user._id), user: safeUser(user) });
  } catch (err) {
    console.error("[signup]", err.message);
    res.status(500).json({ message: "Server error. Please try again." });
  }
});

// ── Login ────────────────────────────────────────────────────
app.post("/auth/login", authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ message: "Email and password are required." });
    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user || !(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ message: "Invalid email or password." });
    res.json({ token: makeToken(user._id), user: safeUser(user) });
  } catch (err) {
    console.error("[login]", err.message);
    res.status(500).json({ message: "Server error. Please try again." });
  }
});

// ── Get current user ─────────────────────────────────────────
app.get("/user/me", auth, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select("-password -__v");
    if (!user) return res.status(404).json({ message: "User not found." });
    res.json({ user });
  } catch {
    res.status(500).json({ message: "Server error." });
  }
});

// ── Credit usage history ─────────────────────────────────────
app.get("/user/history", auth, async (req, res) => {
  try {
    const history = await CreditUsage.find({ userId: req.userId })
      .sort({ date: -1 }).limit(100).select("-__v");
    res.json({ history });
  } catch {
    res.status(500).json({ message: "Server error." });
  }
});

// ── Payment history ──────────────────────────────────────────
app.get("/user/payments", auth, async (req, res) => {
  try {
    const payments = await Payment.find({ userId: req.userId, status: "success" })
      .sort({ createdAt: -1 }).select("-__v");
    res.json({ payments });
  } catch {
    res.status(500).json({ message: "Server error." });
  }
});

// ── Generate images ──────────────────────────────────────────
app.post("/generate", auth, generateLimiter, upload.single("image"), async (req, res) => {
  let rawBuf  = null;
  let variants = [];

  try {
    if (!req.file) return res.status(400).json({ message: "No image file received." });

    // ── Credit check & atomic deduction ─────────────────────
    const user = await User.findById(req.userId);
    if (!user)           return res.status(404).json({ message: "User not found." });
    if (user.credits < 1) return res.status(402).json({ message: "UPGRADE_REQUIRED" });

    // Atomically deduct credit before processing (prevents race conditions)
    const deducted = await User.updateOne(
      { _id: user._id, credits: { $gte: 1 } },
      { $inc: { credits: -1 } }
    );
    if (deducted.modifiedCount === 0)
      return res.status(402).json({ message: "UPGRADE_REQUIRED" });

    await CreditUsage.create({ userId: user._id, creditsUsed: 1 });

    // ── Image generation ────────────────────────────────────
    rawBuf = req.file.buffer;
    req.file.buffer = null; // release early

    console.log(`[generate] Processing for user=${user._id}, size=${rawBuf.length} bytes`);

    variants = await generate20(rawBuf);
    rawBuf   = null; // GC

    if (variants.length !== 20) {
      console.warn(`[generate] Expected 20 variants, got ${variants.length}`);
    }

    // ── Build ZIP in memory ──────────────────────────────────
    const zipBuf = buildZip(variants);

    // Clear variant buffers before responding
    variants.forEach((v, i) => (variants[i].data = null));

    // ── Send ─────────────────────────────────────────────────
    res.setHeader("Content-Type",        "application/zip");
    res.setHeader("Content-Disposition", 'attachment; filename="sellsnap-images.zip"');
    res.setHeader("Content-Length",      String(zipBuf.length));
    res.setHeader("X-Credits-Remaining", String(user.credits - 1));
    res.setHeader("X-Variants-Count",    String(variants.length));
    res.end(zipBuf);

    console.log(`[generate] ✅ Sent ZIP (${zipBuf.length} bytes, 20 variants) to user=${user._id}`);

  } catch (err) {
    console.error("[generate]", err.message, err.stack);
    if (!res.headersSent) {
      if (err.message === "UPGRADE_REQUIRED") {
        return res.status(402).json({ message: "UPGRADE_REQUIRED" });
      }
      res.status(500).json({ message: "Image generation failed. Please try again." });
    }
  } finally {
    // Destroy all buffers — nothing should survive the request
    rawBuf = null;
    variants.forEach((v, i) => { if (v) v.data = null; });
    if (req.file) req.file.buffer = null;
  }
});

// ── Create Razorpay order ────────────────────────────────────
app.post("/payment/create-order", auth, async (req, res) => {
  try {
    const { plan } = req.body;
    if (!PLAN_PRICES[plan])
      return res.status(400).json({ message: "Invalid plan." });

    const amount = PLAN_PRICES[plan];
    const order  = await razorpay.orders.create({
      amount,
      currency: "INR",
      receipt:  `rcpt_${Date.now()}`,
      notes:    { plan, userId: String(req.userId) },
    });

    await Payment.create({
      userId: req.userId, razorpayOrderId: order.id, plan,
      amount: amount / 100, status: "pending",
    });

    res.json({ orderId: order.id, amount, key: process.env.RAZORPAY_KEY_ID });
  } catch (err) {
    console.error("[create-order]", err.message);
    res.status(500).json({ message: "Could not create payment order." });
  }
});

// ── Verify Razorpay payment ──────────────────────────────────
app.post("/payment/verify", auth, async (req, res) => {
  try {
    const { razorpay_order_id, razorpay_payment_id, razorpay_signature, plan } = req.body;

    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature)
      return res.status(400).json({ message: "Missing payment details." });

    const expected = crypto
      .createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
      .update(`${razorpay_order_id}|${razorpay_payment_id}`)
      .digest("hex");

    if (expected !== razorpay_signature)
      return res.status(400).json({ message: "Payment verification failed — invalid signature." });

    const dupe = await Payment.findOne({ razorpayPaymentId: razorpay_payment_id, status: "success" });
    if (dupe) return res.status(409).json({ message: "Payment already processed." });

    await Payment.findOneAndUpdate(
      { razorpayOrderId: razorpay_order_id },
      { razorpayPaymentId: razorpay_payment_id, status: "success", plan }
    );

    const credits = PLAN_CREDITS[plan] || 0;
    const user    = await User.findByIdAndUpdate(
      req.userId,
      { $inc: { credits }, $set: { plan } },
      { new: true }
    );

    res.json({ success: true, credits: user.credits, plan: user.plan });
  } catch (err) {
    console.error("[verify]", err.message);
    res.status(500).json({ message: "Payment verification error." });
  }
});

// ── Contact form ─────────────────────────────────────────────
app.post("/contact", contactLimiter, async (req, res) => {
  try {
    const { name, email, subject, message } = req.body;
    if (!name || !email || !subject || !message)
      return res.status(400).json({ message: "All fields are required." });
    if (!validateEmail(email))
      return res.status(400).json({ message: "Please enter a valid email." });
    if (message.length < 10)
      return res.status(400).json({ message: "Message must be at least 10 characters." });
    if (message.length > 2000)
      return res.status(400).json({ message: "Message too long (max 2000 chars)." });

    const n = sanitize(name);
    const s = sanitize(subject);
    const m = sanitize(message);

    await mailer.sendMail({
      from:    `"SellSnap Contact" <${process.env.MAIL_USER}>`,
      to:      process.env.SUPPORT_EMAIL || process.env.MAIL_USER,
      replyTo: email,
      subject: `[SellSnap] ${s}`,
      html: `<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:24px;background:#f5f5f5;border-radius:10px">
          <h2 style="color:#f59e0b;margin:0 0 16px">📬 New Contact Message</h2>
          <table style="width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden">
            <tr><td style="padding:12px 16px;color:#666;width:120px;background:#fafafa;border-bottom:1px solid #eee"><strong>From</strong></td><td style="padding:12px 16px;border-bottom:1px solid #eee">${n}</td></tr>
            <tr><td style="padding:12px 16px;color:#666;background:#fafafa;border-bottom:1px solid #eee"><strong>Email</strong></td><td style="padding:12px 16px;border-bottom:1px solid #eee"><a href="mailto:${email}">${email}</a></td></tr>
            <tr><td style="padding:12px 16px;color:#666;background:#fafafa"><strong>Subject</strong></td><td style="padding:12px 16px">${s}</td></tr>
          </table>
          <h3 style="margin:20px 0 8px">Message</h3>
          <div style="background:#fff;padding:16px;border-radius:8px;border:1px solid #eee;white-space:pre-wrap;color:#333">${m}</div>
          <p style="font-size:11px;color:#aaa;margin-top:16px">Sent via SellSnap Contact Form</p>
        </div>`,
    });

    await mailer.sendMail({
      from:    `"SellSnap Support" <${process.env.MAIL_USER}>`,
      to:      email,
      subject: `We received your message — SellSnap`,
      html: `<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:24px">
          <h2 style="color:#f59e0b">Hi ${n},</h2>
          <p>Thanks for reaching out! We've received your message about <strong>"${s}"</strong> and will reply within <strong>24 hours</strong>.</p>
          <p>In the meantime you can generate images from your <a href="${process.env.FRONTEND_URL}/dashboard" style="color:#f59e0b">dashboard</a>.</p>
          <p style="color:#999;font-size:12px;margin-top:24px">— The SellSnap Team · support@sellsnap.in</p>
        </div>`,
    });

    res.json({ success: true, message: "Message sent successfully." });
  } catch (err) {
    console.error("[contact]", err.message);
    res.status(500).json({ message: "Failed to send message. Please try again." });
  }
});

// ── Global error handler ─────────────────────────────────────
app.use((err, _req, res, _next) => {
  if (err.code === "LIMIT_FILE_SIZE")      return res.status(413).json({ message: "File too large. Max 10MB." });
  if (err.message === "INVALID_FILE_TYPE") return res.status(415).json({ message: "Unsupported file type. Use JPG, PNG, WEBP." });
  console.error("[unhandled]", err);
  res.status(500).json({ message: "Internal server error." });
});

// ════════════════════════════════════════════════════════════
// START
// ════════════════════════════════════════════════════════════
async function main() {
  try {
    await mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 8000 });
    console.log("✅ MongoDB connected");

    // Pre-load sticker pool at startup so first request isn't slow
    STICKER_POOL = await loadStickers();

    const PORT = parseInt(process.env.PORT || "5000");
    app.listen(PORT, () => console.log(`🚀 SellSnap backend → http://localhost:${PORT}`));
  } catch (err) {
    console.error("❌ Startup failed:", err.message);
    process.exit(1);
  }
}

main();