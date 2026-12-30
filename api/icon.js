// أيقونة راسلني (الخيار 5) بصيغة PNG تُرسم برمجياً بنفس تصميم icon.svg.
// السبب: أدوات الدفع المتاحة تنقل ملفات نصية فقط، فلا يمكن دفع PNG ثنائي مباشرة.
// الاستخدام: /api/icon?size=192 | ?size=512 | ?size=512&maskable=1
import { deflateSync } from 'node:zlib';

const CLEAR = [0, 0, 0, 0];
const WHITE = [255, 255, 255, 255];
function lerp(a, b, t) { return a.map((v, i) => Math.round(v + (b[i] - v) * t)); }
function blend(base, over, alpha) { return base.map((v, i) => i === 3 ? 255 : Math.round(v * (1 - alpha) + over[i] * alpha)); }
function inRoundedRect(x, y, rx, ry, w, h, r) {
  if (x < rx || x > rx + w || y < ry || y > ry + h) return false;
  const cx = Math.max(rx + r, Math.min(x, rx + w - r));
  const cy = Math.max(ry + r, Math.min(y, ry + h - r));
  const dx = x - cx, dy = y - cy;
  return dx * dx + dy * dy <= r * r;
}
function inTriangle(x, y, ax, ay, bx, by, cx, cy) {
  const d = (by - cy) * (ax - cx) + (cx - bx) * (ay - cy);
  const a = ((by - cy) * (x - cx) + (cx - bx) * (y - cy)) / d;
  const b = ((cy - ay) * (x - cx) + (ax - cx) * (y - cy)) / d;
  const c = 1 - a - b;
  return a >= 0 && b >= 0 && c >= 0;
}
function nearSegment(x, y, ax, ay, bx, by, half) {
  const dx = bx - ax, dy = by - ay;
  const t = Math.max(0, Math.min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)));
  const px = ax + t * dx - x, py = ay + t * dy - y;
  return px * px + py * py <= half * half;
}
function inEllipse(x, y, cx, cy, rx, ry) {
  const dx = (x - cx) / rx, dy = (y - cy) / ry;
  return dx * dx + dy * dy <= 1;
}
// سماعة هاتف: قوس سميك بطرفين عريضين (الخيار 5)
const PHONE_PTS = [];
for (let i = 0; i <= 24; i++) {
  const t = i / 24, u = 1 - t;
  PHONE_PTS.push([
    u * u * 198 + 2 * u * t * 158 + t * t * 272,
    u * u * 196 + 2 * u * t * 262 + t * t * 324,
  ]);
}
function inPhone(x, y) {
  for (let i = 0; i < PHONE_PTS.length - 1; i++) {
    if (nearSegment(x, y, PHONE_PTS[i][0], PHONE_PTS[i][1], PHONE_PTS[i + 1][0], PHONE_PTS[i + 1][1], 17)) return true;
  }
  const d1 = (x - 198) ** 2 + (y - 196) ** 2, d2 = (x - 272) ** 2 + (y - 324) ** 2;
  return d1 <= 24 * 24 || d2 <= 24 * 24;
}
function inLines(x, y) {
  return inRoundedRect(x, y, 302, 210, 90, 18, 9) ||
         inRoundedRect(x, y, 302, 247, 90, 18, 9) ||
         inRoundedRect(x, y, 302, 284, 36, 18, 9);
}
function inBubble(x, y, s) {
  return inEllipse(x, y, 256, 244, 174 * s, 142 * s) ||
         inTriangle(x, y, 150, 348, 112, 436, 216, 378);
}
// نقطة في فضاء تصميم 512×512 مطابق لـ icon.svg (الأيقونة 5: فقاعة خضراء لامعة، سماعة بيضاء، خطوط رسالة)
function colorAt(x, y, maskable) {
  if (maskable) {
    x = 256 + (x - 256) / 0.8;
    y = 256 + (y - 256) / 0.8;
  } else if (!inRoundedRect(x, y, 0, 0, 512, 512, 118)) {
    return CLEAR;
  }
  let c = lerp([10, 77, 58, 255], [46, 224, 111, 255], Math.max(0, Math.min(1, (x + y) / 1024)));
  if (inBubble(x, y, 1.035)) c = WHITE;
  if (inBubble(x, y, 1)) {
    c = lerp([242, 255, 247, 255], [18, 183, 106, 255], Math.max(0, Math.min(1, (y - 102) / 284)));
    if (inEllipse(x, y, 256, 168, 128, 42)) c = blend(c, WHITE, 0.45);
  }
  if (inPhone(x - 5, y - 8) || inLines(x - 5, y - 8)) c = blend(c, [10, 107, 74, 255], 0.28);
  if (inPhone(x, y) || inLines(x, y)) c = WHITE;
  return c;
}
const CRC_TABLE = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}
function renderPng(size, maskable) {
  const SS = 3; // تنعيم الحواف
  const raw = Buffer.alloc(size * (1 + size * 4));
  let o = 0;
  for (let py = 0; py < size; py++) {
    raw[o++] = 0; // filter: none
    for (let px = 0; px < size; px++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < SS; sy++) for (let sx = 0; sx < SS; sx++) {
        const x = ((px + (sx + 0.5) / SS) / size) * 512;
        const y = ((py + (sy + 0.5) / SS) / size) * 512;
        const c = colorAt(x, y, maskable);
        r += c[0] * c[3]; g += c[1] * c[3]; b += c[2] * c[3]; a += c[3];
      }
      const n = SS * SS;
      raw[o++] = a ? Math.round(r / a) : 0;
      raw[o++] = a ? Math.round(g / a) : 0;
      raw[o++] = a ? Math.round(b / a) : 0;
      raw[o++] = Math.round(a / n);
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6; // 8-bit RGBA
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const cache = new Map();
export default function handler(req, res) {
  const url = new URL(req.url, 'https://alhloo-chat.vercel.app');
  const requested = parseInt(url.searchParams.get('size') || '512', 10);
  const size = [144, 180, 192, 512].includes(requested) ? requested : 512;
  const maskable = url.searchParams.get('maskable') === '1';
  const key = size + (maskable ? '-maskable' : '');
  if (!cache.has(key)) cache.set(key, renderPng(size, maskable));
  res.setHeader('Content-Type', 'image/png');
  res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
  res.status(200).send(cache.get(key));
}
