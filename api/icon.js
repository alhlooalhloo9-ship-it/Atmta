// أيقونة راسلني بصيغة PNG تُرسم برمجياً بنفس تصميم icon.svg.
// السبب: أدوات الدفع المتاحة تنقل ملفات نصية فقط، فلا يمكن دفع PNG ثنائي مباشرة.
// الاستخدام: /api/icon?size=192 | ?size=512 | ?size=512&maskable=1
import { deflateSync } from 'node:zlib';

const BG = [0x10, 0x2b, 0x28, 255];
const BUBBLE = [0xdf, 0xf2, 0xe9, 255];
const LINE = [0x13, 0x7c, 0x67, 255];
const CLEAR = [0, 0, 0, 0];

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
// نقطة في فضاء تصميم 512×512 مطابق لـ icon.svg
function colorAt(x, y, maskable) {
  if (maskable) {
    x = 256 + (x - 256) / 0.8;
    y = 256 + (y - 256) / 0.8;
    if (x < -80 || x > 592 || y < -80 || y > 592) return BG;
  } else if (!inRoundedRect(x, y, 0, 0, 512, 512, 128)) {
    return CLEAR;
  }
  let c = BG;
  // ظرف بريدي نعناعي (📨 راسلني) بنفس ألوان الهوية
  if (inRoundedRect(x, y, 96, 150, 320, 212, 28)) c = BUBBLE;
  if (nearSegment(x, y, 112, 176, 256, 282, 13) ||
      nearSegment(x, y, 256, 282, 400, 176, 13) ||
      nearSegment(x, y, 128, 344, 216, 262, 11) ||
      nearSegment(x, y, 384, 344, 296, 262, 11)) c = LINE;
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
