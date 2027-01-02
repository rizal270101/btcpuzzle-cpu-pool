// BTC Puzzle CPU Pool — Cloudflare Worker API (api.btcpuzzle-cpu.my.id)
//
// Kenapa Worker: anti-bot origin Rumahweb memberi HTML challenge untuk
// request client non-browser dari IP cloud, dan tidak ada whitelist
// per-path di cPanel. Jadi API client TIDAK lagi melewati origin:
// Worker ini menyimpan state sendiri di D1 (gratis) dan menjadi API
// publik client (claim/submit/heartbeat/stats/found).
//
// Aturan terkunci yang dijaga di sini:
// - range scan RAHASIA: publik hanya statistik agregat + awalan 3 digit
//   hex klaim aktif/selesai (mis. 0x401…, ember 2^60 key, range utuh
//   tidak terbuka); range hex utuh hanya dikirim ke worker pengklaim;
// - proof-of-work 6 proof key acak (CSPRNG) di dalam range + bukti
//   SHA256(nonce || proof key terurut), terikat klaim (anti-replay);
// - kontribusi dikredit per key terverifikasi (2^40 per range selesai);
// - token worker bisa dicabut (revoked=1 -> auth gagal);
// - temuan hanya ciphertext base64, plaintext tidak pernah diterima.
// Identitas alamat BTC (scan.php): orang cukup tempel alamat BTC,
// tanpa token/password. Akun dibuat otomatis per alamat valid, token
// internal dibuat server (label web-address, hash saja, tidak pernah
// dikirim ke browser). Kontribusi scan HP tercatat ke alamat itu;
// STB/cloud yang daftar/token dengan alamat sama menyatu ke akun yang
// sama (upsertAccount menggabungkan akun lama). Alamat BTC itu publik:
// orang lain yang scan atas alamatmu hanya MENAMBAH kontribusimu,
// hadiah tetap dibayar ke alamat itu, tidak bisa diambil orang lain.
// Token yang sudah dibuat di website tetap bisa dipakai: website
// menyinkronkan HASH token (bukan plaintext) ke /admin/sync-token,
// atau operator men-seed hash dari MySQL sekali (lihat README-DEPLOY.md).

export const PUZZLE = 71;
export const TARGET_HASH160 = "f6f5431d25bbf7b12e8add9af5e3475c44a0a5b8";
export const BASE = 1n << 70n; // awal rentang Puzzle #71
export const RANGE_SIZE_EXP = 40;
export const PROOF_COUNT = 6;
export const CLAIM_EXPIRY_DAYS = 14;
export const MAX_ACTIVE_CLAIMS = 3;
export const OPERATOR_SHARE_PERCENT = 30;
// Rotasi ADMIN_SECRET pola hash (31 Des 2026): kode Worker hanya menyimpan
// SHA256 secret admin baru, jadi aman ikut repo publik dan tidak ada nilai
// yang perlu disalin manual ke Cloudflare. Plaintext-nya hanya ada di
// hosting lib/admin_secret.php (izin 600, ditolak .htaccess) dan dikirim
// website lewat header X-Admin-Secret seperti biasa. env.ADMIN_SECRET lama
// masih diterima sebagai fallback SELAMA transisi; sesudah secret baru
// terverifikasi jalan, fallback itu wajib dicabut (hapus Variable di
// Cloudflare + blok [vars] di wrangler.toml, atau hapus cabang fallback
// ini) supaya nilai lama yang pernah terekspos benar-benar mati.
export const ADMIN_SECRET_SHA256 = "77f635d190f928e143354042a302e4312c90152d1e7d808add0a412b4b15895f"; // 30% operator / 70% kontributor (keputusan Hai 30 Des 2026)
// Scan dari Browser: klaim mini 2^22 key dari partisi khusus di ujung
// rentang (chunk normal teratas dicadangkan), supaya tidak tumpang tindih
// dengan range normal 2^40 dan tidak mengunci range besar untuk kerja
// kecil. chunk_idx browser = BROWSER_CHUNK_OFFSET + indeks mini.
export const BROWSER_RANGE_EXP = 22;
export const BROWSER_KEYS_PER_RANGE = 2 ** BROWSER_RANGE_EXP;
export const BROWSER_RESERVED_CHUNKS = 1 << 20; // 0,098% rentang, khusus browser
export const BROWSER_CHUNK_OFFSET = 2 ** 31; // bukan 1<<31 (negatif di JS)
export const BROWSER_MINI_COUNT = BROWSER_RESERVED_CHUNKS * 2 ** (RANGE_SIZE_EXP - BROWSER_RANGE_EXP); // 2^38
export const BROWSER_CLAIM_EXPIRY_SEC = 2 * 3600;
export const isBrowserChunk = (chunkIdx) => Number(chunkIdx) >= BROWSER_CHUNK_OFFSET;
export const claimRangeExp = (chunkIdx) => isBrowserChunk(chunkIdx) ? BROWSER_RANGE_EXP : RANGE_SIZE_EXP;
// Daftar sidik jari client resmi: versi -> { client_sha256, binary: nama->sha256 }.
// Klaim + heartbeat WAJIB melaporkan sidik jari yang ada di sini; yang tidak
// dikenal ditolak (403) sehingga client hasil utak-atik tidak mendapat range.
// Catatan jujur: ini lapisan deteksi, bukan bukti mutlak — client yang diubah
// bisa berbohong soal sidik jarinya; penutupnya aturan blokir akun+token+IP.
// Rilis baru: tambahkan entri versi baru di sini SEBELUM menyebar zip-nya.
export const OFFICIAL_CLIENTS = {
  // v1.5/web-1.7: heartbeat membawa identitas mesin persisten +
  // proof/progres klaim untuk halaman Akun Saya (tanpa request baru).
  "1.5": {
    client_sha256: "eb4c8ced0ed9ca25d62a3dc2fc3c27192950dd65cc0dbaecdcd6c2ae23883ad5",
    binary: {
      "cscan-x86_64": "126b28ac4cfa32c73980be895687b11e8db50961dcbcea858ad13574c7310324",
      "cscan-x86_64-avx512": "7b838bd203e709d4e2b1c6010ac9bf2e31b053c872ed0cde3d0615acbfdd0332",
      "cscan-x86_64-avx512-noifma": "c4b5b025d8c76ccd5f37b913ecbd84dba937cbd5ce946b7a60413b62b890c4da",
      "cscan-aarch64": "2b535f916124567ac59f281d6a5e1613dd5e9d41c33d98d514865157fcb78539",
      "python-fallback": "eb4c8ced0ed9ca25d62a3dc2fc3c27192950dd65cc0dbaecdcd6c2ae23883ad5",
    },
  },
  // web-1.8: CPU Scan Browser jalur WebAssembly (browser-wasm.wasm,
  // ±4,5x JS BigInt terukur) + uji mandiri, fallback JS tetap ada.
  "web-1.8": {
    client_sha256: "680d894751510add551462757cb99f02ce4207b27d4e3be1c233521be7d12ae9",
    binary: {
      "browser-wasm": "9fc1b391535adf6c73cbeda0813f50c2f65dc22a26dab4ec31327bf248698ce3",
      "browser-js": "3367d5544c814c22b80d23d2f94fe54dcd4aa1432a50fb4fb84a69498468f7a9",
      "browser-gpu": "680d894751510add551462757cb99f02ce4207b27d4e3be1c233521be7d12ae9",
    },
  },
  "web-1.7": {
    client_sha256: "5537979a958ec7c5a91044d0d01967fae054187ea0c272e74e8e8910d0f17f76",
    binary: {
      "browser-js": "03f1922aff278bca048dd2992c0688e065aea2ef58a4c2ed52a792178dd796bd",
      "browser-gpu": "5537979a958ec7c5a91044d0d01967fae054187ea0c272e74e8e8910d0f17f76",
    },
  },
  "1.4": {
    client_sha256: "556142585f8e520202ac8ebb68bfd63bc2f43f6f350dcafd0d4317812c37565a",
    binary: {
      "cscan-x86_64": "126b28ac4cfa32c73980be895687b11e8db50961dcbcea858ad13574c7310324",
      "cscan-x86_64-avx512": "7b838bd203e709d4e2b1c6010ac9bf2e31b053c872ed0cde3d0615acbfdd0332",
      "cscan-x86_64-avx512-noifma": "c4b5b025d8c76ccd5f37b913ecbd84dba937cbd5ce946b7a60413b62b890c4da",
      "cscan-aarch64": "2b535f916124567ac59f281d6a5e1613dd5e9d41c33d98d514865157fcb78539",
      "python-fallback": "556142585f8e520202ac8ebb68bfd63bc2f43f6f350dcafd0d4317812c37565a",
    },
  },
  "1.3": {
    client_sha256: "ea5fd89f13292cfa41d0a03d40efd90df6fbe269dbc8f505d8f5333a530eff22",
    binary: {
      "cscan-x86_64": "126b28ac4cfa32c73980be895687b11e8db50961dcbcea858ad13574c7310324",
      "cscan-x86_64-avx512": "7b838bd203e709d4e2b1c6010ac9bf2e31b053c872ed0cde3d0615acbfdd0332",
      "cscan-x86_64-avx512-noifma": "c4b5b025d8c76ccd5f37b913ecbd84dba937cbd5ce946b7a60413b62b890c4da",
      "cscan-aarch64": "2b535f916124567ac59f281d6a5e1613dd5e9d41c33d98d514865157fcb78539",
      "python-fallback": "ea5fd89f13292cfa41d0a03d40efd90df6fbe269dbc8f505d8f5333a530eff22",
    },
  },
  // Client web (Scan dari Browser): client_sha256 = SHA-256
  // assets/browser-scan.js, binary browser-js = SHA-256
  // assets/browser-worker.js, browser-gpu = file utama yang sama
  // (shader WGSL ada di dalamnya). Deploy Worker + kedua aset bersamaan;
  // ubah aset = perbarui hash di sini dulu.
  "web-1.6": {
    client_sha256: "0e862e74e5978911a05e811d83afc1e1d954515bf3430c701f0a2c49f8b202bb",
    binary: {
      "browser-js": "03f1922aff278bca048dd2992c0688e065aea2ef58a4c2ed52a792178dd796bd",
      "browser-gpu": "0e862e74e5978911a05e811d83afc1e1d954515bf3430c701f0a2c49f8b202bb",
    },
  },
  "web-1.5": {
    client_sha256: "e642df79ea3378bdc98747e6274347ea9c6f837b252bd697844c1bae9c46b999",
    binary: {
      "browser-js": "03f1922aff278bca048dd2992c0688e065aea2ef58a4c2ed52a792178dd796bd",
      "browser-gpu": "e642df79ea3378bdc98747e6274347ea9c6f837b252bd697844c1bae9c46b999",
    },
  },
  "web-1.4": {
    client_sha256: "abac6e26356e9d8a5d0ba7a313a000b255890ad11186ece1c7fbbe28870e391f",
    binary: {
      "browser-js": "03f1922aff278bca048dd2992c0688e065aea2ef58a4c2ed52a792178dd796bd",
      "browser-gpu": "abac6e26356e9d8a5d0ba7a313a000b255890ad11186ece1c7fbbe28870e391f",
    },
  },
  "web-1.3": {
    client_sha256: "6c925763a26c00794a42f5fe3a90bf0b639e1b9a833311597da011366da68a47",
    binary: {
      "browser-js": "03f1922aff278bca048dd2992c0688e065aea2ef58a4c2ed52a792178dd796bd",
      "browser-gpu": "6c925763a26c00794a42f5fe3a90bf0b639e1b9a833311597da011366da68a47",
    },
  },
  "web-1.2": {
    client_sha256: "6e59b9bef620db4e8860d1970f0d4858ef1a22892a692d7b2dd2ddf1baa7f656",
    binary: {
      "browser-js": "e9bac3cc4fbe324945c43926094dc91f59ed281b8952312365881f6900353eeb",
      "browser-gpu": "6e59b9bef620db4e8860d1970f0d4858ef1a22892a692d7b2dd2ddf1baa7f656",
    },
  },
  "web-1.1": {
    client_sha256: "8bfb92226c5b28743e9554f07cccd848741339939d281bc594e3193358300367",
    binary: {
      "browser-js": "e9bac3cc4fbe324945c43926094dc91f59ed281b8952312365881f6900353eeb",
      "browser-gpu": "8bfb92226c5b28743e9554f07cccd848741339939d281bc594e3193358300367",
    },
  },
  "web-1.0": {
    client_sha256: "4fd78f620afeb62c7ffb6ffb02d8cc4535e0a3d06ab30d733b3d899ca4fe9c31",
    binary: {
      "browser-js": "e9bac3cc4fbe324945c43926094dc91f59ed281b8952312365881f6900353eeb",
      "browser-gpu": "4fd78f620afeb62c7ffb6ffb02d8cc4535e0a3d06ab30d733b3d899ca4fe9c31",
    },
  },
};
export function officialClientOk(body) {
  const rel = OFFICIAL_CLIENTS[String((body && body.client_version) || "")];
  if (!rel) return false;
  if (String(body.client_sha256 || "").toLowerCase() !== rel.client_sha256) return false;
  const want = rel.binary[String(body.binary_name || "")];
  return !!want && String(body.binary_sha256 || "").toLowerCase() === want;
}
const TOTAL_CHUNKS = 1 << (70 - RANGE_SIZE_EXP); // 2^30 range
const NORMAL_CHUNKS = TOTAL_CHUNKS - BROWSER_RESERVED_CHUNKS;
const KEYS_PER_RANGE = 2 ** RANGE_SIZE_EXP;

// ---------- util bytes/hex ----------
const enc = new TextEncoder();
export function bytesToHex(b) {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}
export function hexToBytes(h) {
  h = h.toLowerCase().replace(/^0x/, "");
  if (h.length % 2) h = "0" + h;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
export async function sha256Hex(data) {
  const buf = typeof data === "string" ? enc.encode(data) : data;
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", buf)));
}
function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}
function randomBelow(limit) {
  // limit <= 2^32, rejection sampling supaya tidak bias.
  const max = Math.floor(2 ** 32 / limit) * limit;
  const buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); } while (buf[0] >= max);
  return buf[0] % limit;
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
// ---------- validasi alamat BTC (identitas scan.php) ----------
// Base58Check (1.../3...) + Bech32/Bech32m (bc1q.../bc1p...) dengan
// checksum sungguhan, bukan cuma pola. Balik alamat ternormalisasi
// (bc1 huruf kecil) atau null bila tidak valid.
export const TARGET_ADDRESS = "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU";
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Decode(str) {
  let n = 0n;
  for (const ch of str) {
    const i = B58.indexOf(ch);
    if (i < 0) return null;
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const body = n === 0n ? new Uint8Array(0) : hexToBytes(hex);
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  return out;
}
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}
export async function normalizeBtcAddress(raw) {
  const a = String(raw || "").trim();
  if (!a || a.length > 90) return null;
  if (/^bc1/i.test(a)) {
    const lower = a.toLowerCase();
    if (a !== lower && a !== a.toUpperCase()) return null;
    const data = lower.slice(3);
    if (data.length < 6 || data.length > 71) return null;
    const values = [];
    for (const ch of data) {
      const i = BECH32_CHARSET.indexOf(ch);
      if (i < 0) return null;
      values.push(i);
    }
    const hrpExpand = [98 >> 5, 99 >> 5, 0, 98 & 31, 99 & 31]; // hrp "bc"
    const polymod = bech32Polymod([...hrpExpand, ...values]);
    const witver = values[0];
    if (witver === 0 ? polymod !== 1 : polymod !== 0x2bc830a3) return null;
    if (witver > 16) return null;
    let bits = 0, acc = 0, progLen = 0;
    for (const v of values.slice(1, -6)) {
      acc = (acc << 5) | v; bits += 5;
      while (bits >= 8) { bits -= 8; progLen++; }
    }
    if (progLen < 2 || progLen > 40) return null;
    if (witver === 0 && progLen !== 20 && progLen !== 32) return null;
    if (witver === 1 && progLen !== 32) return null;
    return lower;
  }
  if (/^[13]/.test(a)) {
    if (a.length < 26 || a.length > 35) return null;
    const decoded = base58Decode(a);
    if (!decoded || decoded.length !== 25) return null;
    if (decoded[0] !== 0x00 && decoded[0] !== 0x05) return null;
    const payload = decoded.slice(0, 21), check = decoded.slice(21);
    const h1 = new Uint8Array(await crypto.subtle.digest("SHA-256", payload));
    const h2 = new Uint8Array(await crypto.subtle.digest("SHA-256", h1));
    if (!timingSafeEqual(bytesToHex(check), bytesToHex(h2.slice(0, 4)))) return null;
    return a;
  }
  return null;
}
export function maskAddress(a) {
  return a && a.length > 12 ? a.slice(0, 6) + "..." + a.slice(-4) : a;
}

// ---------- RIPEMD-160 (WebCrypto tidak menyediakannya) ----------
const RL = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13];
const RR = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11];
const SL = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6];
const SR = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11];
const KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];
function ripemdF(j, x, y, z) {
  if (j < 16) return x ^ y ^ z;
  if (j < 32) return (x & y) | (~x & z);
  if (j < 48) return (x | ~y) ^ z;
  if (j < 64) return (x & z) | (y & ~z);
  return x ^ (y | ~z);
}
const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
export function ripemd160(msg) {
  const ml = msg.length;
  const padded = new Uint8Array(((ml + 9 + 63) >> 6) << 6);
  padded.set(msg);
  padded[ml] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, (ml * 8) >>> 0, true);
  dv.setUint32(padded.length - 4, Math.floor(ml / 2 ** 29), true);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, true);
    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;
    for (let j = 0; j < 80; j++) {
      let t = (rotl((al + ripemdF(j, bl, cl, dl) + w[RL[j]] + KL[(j / 16) | 0]) >>> 0, SL[j]) + el) >>> 0;
      al = el; el = dl; dl = rotl(cl, 10); cl = bl; bl = t;
      t = (rotl((ar + ripemdF(79 - j, br, cr, dr) + w[RR[j]] + KR[(j / 16) | 0]) >>> 0, SR[j]) + er) >>> 0;
      ar = er; er = dr; dr = rotl(cr, 10); cr = br; br = t;
    }
    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0;
    h2 = (h3 + el + ar) >>> 0;
    h3 = (h4 + al + br) >>> 0;
    h4 = (h0 + bl + cr) >>> 0;
    h0 = t;
  }
  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => odv.setUint32(i * 4, h, true));
  return out;
}

// ---------- secp256k1 (BigInt Jacobian, batch inversion) ----------
const P = (1n << 256n) - (1n << 32n) - 977n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const mod = (a) => { a %= P; return a < 0n ? a + P : a; };
function ptDouble([x, y, z]) {
  if (y === 0n) return null;
  const yy = mod(y * y), s = mod(4n * x * yy), m = mod(3n * x * x);
  const x2 = mod(m * m - 2n * s);
  return [x2, mod(m * (s - x2) - 8n * yy * yy), mod(2n * y * z)];
}
function ptAdd(a, b) {
  if (!a) return b;
  if (!b) return a;
  const [x1, y1, z1] = a, [x2, y2, z2] = b;
  const z1z1 = mod(z1 * z1), z2z2 = mod(z2 * z2);
  const u1 = mod(x1 * z2z2), u2 = mod(x2 * z1z1);
  const s1 = mod(y1 * z2 * z2z2), s2 = mod(y2 * z1 * z1z1);
  if (u1 === u2) return s1 === s2 ? ptDouble(a) : null;
  const h = mod(u2 - u1), r = mod(s2 - s1), hh = mod(h * h), hhh = mod(h * hh);
  const x3 = mod(r * r - hhh - 2n * u1 * hh);
  return [x3, mod(r * (u1 * hh - x3) - s1 * hhh), mod(h * z1 * z2)];
}
let oddMultiples = null; // [G,3G,5G,...,15G] Jacobian, dihitung sekali per isolate
function scalarMul(k) {
  // wNAF lebar 4: ~71 doubling + ~14 addition untuk k 71-bit (hemat CPU
  // Worker dibanding double-and-add biasa), hasil identik.
  if (!oddMultiples) {
    const g2 = ptDouble([GX, GY, 1n]);
    oddMultiples = [[GX, GY, 1n]];
    for (let i = 1; i < 8; i++) oddMultiples.push(ptAdd(oddMultiples[i - 1], g2));
  }
  const digits = [];
  let kk = k;
  while (kk > 0n) {
    if (kk & 1n) {
      let d = Number(kk & 15n);
      if (d >= 8) d -= 16;
      digits.push(d);
      kk -= BigInt(d);
    } else digits.push(0);
    kk >>= 1n;
  }
  let r = null;
  for (let i = digits.length - 1; i >= 0; i--) {
    if (r) r = ptDouble(r);
    const d = digits[i];
    if (d > 0) r = ptAdd(r, oddMultiples[(d - 1) / 2]);
    else if (d < 0) {
      const [x, y, z] = oddMultiples[(-d - 1) / 2];
      r = ptAdd(r, [x, mod(-y), z]);
    }
  }
  return r;
}
function modInv(a) {
  let e = P - 2n, r = 1n, b = mod(a);
  while (e > 0n) { if (e & 1n) r = mod(r * b); b = mod(b * b); e >>= 1n; }
  return r;
}
/** hash160 compressed pubkey untuk banyak private key (BigInt), 1 inversi. */
export async function hash160OfPrivkeys(keys) {
  const pts = keys.map(scalarMul);
  // batch inversion Montgomery
  const prefix = [];
  let acc = 1n;
  for (const pt of pts) { acc = mod(acc * pt[2]); prefix.push(acc); }
  let invAcc = modInv(acc);
  const zinvs = new Array(pts.length);
  for (let i = pts.length - 1; i >= 0; i--) {
    zinvs[i] = mod(invAcc * (i > 0 ? prefix[i - 1] : 1n));
    invAcc = mod(invAcc * pts[i][2]);
  }
  const out = [];
  for (let i = 0; i < pts.length; i++) {
    const [x, y] = pts[i];
    const zi2 = mod(zinvs[i] * zinvs[i]);
    const ax = mod(x * zi2), ay = mod(y * zi2 * zinvs[i]);
    const pub = new Uint8Array(33);
    pub[0] = 0x02 | Number(ay & 1n);
    pub.set(hexToBytes(ax.toString(16).padStart(64, "0")), 1);
    const sha = new Uint8Array(await crypto.subtle.digest("SHA-256", pub));
    out.push(bytesToHex(ripemd160(sha)));
  }
  return out;
}
export async function hash160OfPrivkey(k) {
  return (await hash160OfPrivkeys([k]))[0];
}

function historyShape(a, totalKeys, browserRanges, activeBrowserClaim) {
  const pct = totalKeys ? a.contribution_keys / totalKeys * 100 : 0;
  return {
    btc_address_masked: maskAddress(a.btc_address),
    is_operator: !!a.is_operator,
    contribution_keys: a.contribution_keys,
    ranges_completed: a.ranges_completed,
    browser_ranges_completed: browserRanges,
    contribution_percent: Math.round(pct * 10000) / 10000,
    estimated_share_btc: Math.round(pct / 100 * 0.70 * 7.1 * 1e8) / 1e8,
    operator_share_percent: OPERATOR_SHARE_PERCENT,
    contributor_share_percent: 100 - OPERATOR_SHARE_PERCENT,
    active_browser_claim: !!activeBrowserClaim,
    created_at: a.created_at,
  };
}

// ---------- mesin + progres klaim (halaman Akun Saya) ----------
// Client install + Scan Browser mengirim identitas mesin persisten dan
// proof/progres klaim aktif menumpang heartbeat yang sudah ada. Server
// memvalidasi: klaim harus milik akun pengirim dan masih aktif, proof
// dibatasi 0..6, key selesai dibatasi ukuran range. Range hex/chunk
// tidak pernah ikut ke respons akun.
export const MACHINE_ONLINE_SEC = 600;
export function sanitizeMachine(body) {
  const id = String((body && body.machine_id) || "");
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(id)) return null;
  const name = String((body && body.machine_name) || "")
    .replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 40);
  const version = String((body && body.client_version) || "").slice(0, 16);
  return { machine_id: id, name,
    kind: version.startsWith("web-") ? "browser" : "install",
    client_version: version };
}
export async function sanitizeProgress(store, auth, body, now) {
  const claimId = Number(body && body.claim_id);
  if (!Number.isInteger(claimId) || claimId <= 0) return null;
  const claim = await store.getClaim(claimId, auth.account_id);
  if (!claim || claim.status !== "active" || claim.expires_at <= now) return null;
  const size = 2 ** claimRangeExp(claim.chunk_idx);
  const clamp = (v, hi) => Math.max(0, Math.min(hi, Math.floor(Number(v) || 0)));
  return { claim_id: claimId, proof_found: clamp(body.proof_found, PROOF_COUNT),
    keys_done: clamp(body.keys_done, size) };
}
function machineShape(m, now) {
  return { name: m.name || "", kind: m.kind || "install",
    client_version: m.client_version || "",
    online: m.last_seen_at >= now - MACHINE_ONLINE_SEC,
    last_seen_at: m.last_seen_at, reported_speed: m.reported_speed || 0,
    claim_id: m.claim_id ?? null, proof_found: m.proof_found ?? null,
    keys_done: m.keys_done ?? null };
}
function claimShape(c, machines, now) {
  const size = 2 ** claimRangeExp(c.chunk_idx);
  const status = c.status === "active" && c.expires_at <= now ? "expired" : c.status;
  const reps = machines.filter((m) => m.claim_id === c.id);
  let proof = null, done = null, updated = null;
  if (status === "completed") { proof = PROOF_COUNT; done = size; }
  else if (reps.length) {
    proof = Math.max(...reps.map((m) => m.proof_found ?? 0));
    done = Math.max(...reps.map((m) => m.keys_done ?? 0));
    updated = Math.max(...reps.map((m) => m.last_seen_at));
  }
  return { id: c.id, status, kind: isBrowserChunk(c.chunk_idx) ? "browser" : "install",
    claimed_at: c.claimed_at, expires_at: c.expires_at,
    completed_at: c.completed_at, range_size_keys: size,
    proof_found: proof, proof_total: PROOF_COUNT, keys_done: done,
    progress_percent: done === null ? null
      : Math.round(done / size * 100 * 100) / 100,
    progress_updated_at: updated };
}
// Urutan klaim akun: klaim aktif yang belum kedaluwarsa SELALU duluan
// (terbaru dulu di dalam kelompoknya), baru riwayat selesai/kedaluwarsa.
// Tanpa ini klaim install aktif lama (mis. #1) terdorong keluar daftar
// 20 klaim terbaru oleh puluhan klaim browser selesai, sehingga proof
// 3/6-nya tidak kelihatan di Akun Saya.
function isLiveActiveClaim(c, now) {
  return c.status === "active" && c.expires_at > now;
}
function sortClaimsActiveFirst(claims, now) {
  return [...claims].sort((x, y) =>
    isLiveActiveClaim(y, now) - isLiveActiveClaim(x, now) || y.id - x.id);
}
function accountShape(a, tokens, claims, machines, now) {
  const ms = [...machines].sort((x, y) =>
    (y.last_seen_at >= now - MACHINE_ONLINE_SEC) -
    (x.last_seen_at >= now - MACHINE_ONLINE_SEC) ||
    y.last_seen_at - x.last_seen_at);
  return { id: a.id, btc_address: a.btc_address, is_operator: !!a.is_operator,
    contribution_keys: a.contribution_keys, ranges_completed: a.ranges_completed,
    machines_total: ms.length,
    machines_online: ms.filter((m) => m.last_seen_at >= now - MACHINE_ONLINE_SEC).length,
    machines: ms.slice(0, 50).map((m) => machineShape(m, now)),
    tokens: tokens.map((t) => ({ id: t.id, label: t.label, revoked: !!t.revoked,
      last_seen_at: t.last_seen_at, reported_speed: t.reported_speed })),
    claims: sortClaimsActiveFirst(claims, now)
      .map((c) => claimShape(c, ms, now)) };
}

// ---------- store: D1 (produksi) & memory (uji lokal) ----------
export function createMemoryStore() {
  const accounts = new Map(), tokens = new Map(), claims = new Map();
  const machines = new Map(); // "account_id|machine_id" -> baris mesin
  const proofs = new Map(), found = [];
  let nextAccount = 1, nextToken = 1, nextClaim = 1, nextFound = 1;
  return {
    async upsertAccount({ id, btc_address, is_operator = 0, contribution_keys, ranges_completed }) {
      // Kunci penyatuan = alamat BTC. Bila akun alamat ini sudah ada
      // (mis. dibuat scan HP) dan sinkronisasi website membawa id lain
      // (mis. placeholder operator), gabungkan: kontribusi dijumlah,
      // klaim/token/temuan pindah, akun lama dihapus. Histori menyatu.
      const byAddr = [...accounts.values()].find((a) => a.btc_address === btc_address);
      const byId = id ? accounts.get(id) : null;
      if (byAddr && byId && byAddr.id !== byId.id) {
        byAddr.contribution_keys += byId.contribution_keys;
        byAddr.ranges_completed += byId.ranges_completed;
        byAddr.is_operator = is_operator ? 1 : byAddr.is_operator;
        for (const c of claims.values()) if (c.account_id === byId.id) c.account_id = byAddr.id;
        for (const t of tokens.values()) if (t.account_id === byId.id) t.account_id = byAddr.id;
        for (const f of found) if (f.account_id === byId.id) f.account_id = byAddr.id;
        for (const [k, m] of [...machines]) if (m.account_id === byId.id) {
          machines.delete(k); m.account_id = byAddr.id;
          machines.set(byAddr.id + "|" + m.machine_id, m);
        }
        accounts.delete(byId.id);
        return byAddr;
      }
      if (byAddr) { byAddr.is_operator = is_operator ? 1 : 0; return byAddr; }
      if (byId) {
        byId.btc_address = btc_address; byId.is_operator = is_operator ? 1 : 0;
        return byId;
      }
      const acc = { id: id || nextAccount, btc_address, is_operator: is_operator ? 1 : 0,
        contribution_keys: contribution_keys || 0, ranges_completed: ranges_completed || 0,
        created_at: Math.floor(Date.now() / 1000) };
      accounts.set(acc.id, acc);
      nextAccount = Math.max(nextAccount, acc.id + 1);
      return acc;
    },
    async getOrCreateAddressAccount(btc_address) {
      // Akun otomatis per alamat (scan.php). TIDAK menyentuh is_operator
      // maupun kontribusi akun yang sudah ada.
      let acc = [...accounts.values()].find((a) => a.btc_address === btc_address);
      if (!acc) {
        acc = { id: nextAccount++, btc_address, is_operator: 0,
          contribution_keys: 0, ranges_completed: 0,
          created_at: Math.floor(Date.now() / 1000) };
        accounts.set(acc.id, acc);
      }
      return acc;
    },
    async webToken(accountId) {
      // Token internal browser: dibuat server, hash saja disimpan,
      // plaintext tidak pernah dikirim ke browser/pengguna.
      let t = [...tokens.values()].find((x) =>
        x.account_id === accountId && x.label === "web-address" && !x.revoked);
      if (!t) {
        t = { id: nextToken++, account_id: accountId,
          token_hash: bytesToHex(randomBytes(32)), label: "web-address",
          revoked: 0, last_seen_at: null, reported_speed: 0,
          created_at: Math.floor(Date.now() / 1000) };
        tokens.set(t.id, t);
      }
      return t;
    },
    async accountHistory(btc_address, now) {
      const a = [...accounts.values()].find((x) => x.btc_address === btc_address);
      if (!a) return null;
      const total = [...accounts.values()].reduce((s2, x) => s2 + x.contribution_keys, 0);
      const mine = [...claims.values()].filter((c) => c.account_id === a.id);
      return historyShape(a, total,
        mine.filter((c) => c.status === "completed" && isBrowserChunk(c.chunk_idx)).length,
        mine.some((c) => c.status === "active" && c.expires_at > now && isBrowserChunk(c.chunk_idx)));
    },
    async upsertToken({ account_id, token_hash, label = "", revoked = 0 }) {
      let t = [...tokens.values()].find((x) => x.token_hash === token_hash);
      if (!t) {
        t = { id: nextToken++, account_id, token_hash, label, revoked: revoked ? 1 : 0,
          last_seen_at: null, reported_speed: 0, created_at: Math.floor(Date.now() / 1000) };
        tokens.set(t.id, t);
      } else { t.account_id = account_id; t.label = label; t.revoked = revoked ? 1 : 0; }
      return t;
    },
    async authByTokenHash(hash) {
      const t = [...tokens.values()].find((x) => x.token_hash === hash && !x.revoked);
      if (!t) return null;
      const a = accounts.get(t.account_id);
      return a ? { token_id: t.id, account_id: a.id, btc_address: a.btc_address, is_operator: a.is_operator } : null;
    },
    async countActiveClaims(accountId, now, browser) {
      return [...claims.values()].filter((c) => c.account_id === accountId && c.status === "active" &&
        c.expires_at > now && (browser === undefined || isBrowserChunk(c.chunk_idx) === browser)).length;
    },
    async expireClaims(now) {
      for (const c of claims.values()) if (c.status === "active" && c.expires_at <= now) c.status = "expired";
    },
    async chunkTaken(chunkIdx, now) {
      return [...claims.values()].some((c) => c.chunk_idx === chunkIdx &&
        (c.status === "completed" || (c.status === "active" && c.expires_at > now)));
    },
    async insertClaim(c, proofKeyHashes, proofTargets = null) {
      for (const o of claims.values()) {
        if (o.chunk_idx === c.chunk_idx && (o.status === "active" || o.status === "completed")) {
          throw new Error("UNIQUE constraint failed: claims.chunk_idx");
        }
      }
      // proof_targets (hash160 target proof, bukan proof key) disimpan
      // supaya klaim browser aktif bisa dikirim ulang ke perangkat baru
      // dengan alamat BTC yang sama (pindah HP tidak ditolak 409).
      const claim = { ...c, id: nextClaim++, status: "active", completed_at: null, credited: 0, credit_token: null,
        proof_targets: proofTargets ? JSON.stringify(proofTargets) : null };
      claims.set(claim.id, claim);
      proofs.set(claim.id, [...proofKeyHashes]);
      return claim.id;
    },
    async getClaim(id, accountId) {
      const c = claims.get(id);
      return c && c.account_id === accountId ? { ...c } : null;
    },
    async getClaimAny(id) {
      const c = claims.get(id);
      return c ? { ...c } : null;
    },
    async getProofHashes(claimId) { return [...(proofs.get(claimId) || [])]; },
    async getActiveBrowserClaim(accountId, now) {
      const act = [...claims.values()].filter((c) => c.account_id === accountId &&
        c.status === "active" && c.expires_at > now && isBrowserChunk(c.chunk_idx))
        .sort((a, b) => b.id - a.id);
      return act.length ? { ...act[0] } : null;
    },
    async resumeClaim(id, tokenId, expiresAt) {
      const c = claims.get(id);
      if (!c || c.status !== "active") return false;
      c.token_id = tokenId; c.expires_at = expiresAt;
      return true;
    },
    async expireClaim(id) { const c = claims.get(id); if (c && c.status === "active") c.status = "expired"; },
    async completeClaim(id, accountId, keysCredited, now, rangesIncrement = 1) {
      const c = claims.get(id);
      if (!c || c.status !== "active" || c.credited) return false;
      c.status = "completed"; c.completed_at = now; c.credited = 1;
      c.account_id = accountId; // klaim pindah ke akun yang dikredit
      const a = accounts.get(accountId);
      a.contribution_keys += keysCredited; a.ranges_completed += rangesIncrement;
      return true;
    },
    async heartbeat(auth, speed, now, keySamples = [], machine = null, progress = null) {
      const t = tokens.get(auth.token_id);
      if (t) { t.last_seen_at = now; t.reported_speed = Math.max(0, speed | 0);
        if (keySamples.length) t.key_samples = keySamples; }
      if (machine) {
        const key = auth.account_id + "|" + machine.machine_id;
        const old = machines.get(key);
        machines.set(key, { account_id: auth.account_id, token_id: auth.token_id,
          ...machine, last_seen_at: now,
          reported_speed: Math.max(0, speed | 0),
          claim_id: progress ? progress.claim_id : null,
          proof_found: progress ? progress.proof_found : null,
          keys_done: progress ? progress.keys_done : null,
          created_at: old ? old.created_at : now });
      }
    },
    async insertFound(accountId, claimId, ciphertext, now) {
      const r = { id: nextFound++, account_id: accountId, claim_id: claimId, ciphertext, created_at: now };
      found.push(r); return r.id;
    },
    async listFound(limit = 20) { return found.slice(-limit).reverse(); },
    async stats(now) {
      const accs = [...accounts.values()];
      const keys = accs.reduce((s, a) => s + a.contribution_keys, 0);
      const online = [...tokens.values()].filter((t) => !t.revoked && t.last_seen_at >= now - 600);
      return {
        ranges_completed: [...claims.values()].filter((c) => c.status === "completed" && !isBrowserChunk(c.chunk_idx)).length,
        browser_ranges_completed: [...claims.values()].filter((c) => c.status === "completed" && isBrowserChunk(c.chunk_idx)).length,
        keys_verified: keys,
        claim_prefixes: claimPrefixes([...claims.values()]
          .filter((c) => c.status === "completed" ||
            (c.status === "active" && c.expires_at > now))
          .sort((a, b) => b.id - a.id)),
        key_samples: aggregateKeySamples([...tokens.values()]
          .filter((t) => !t.revoked), now),
        workers_online: online.length,
        pool_speed: online.reduce((s, t) => s + t.reported_speed, 0),
        accounts: accs.length,
        top: accs.filter((a) => a.contribution_keys > 0)
          .sort((a, b) => b.contribution_keys - a.contribution_keys).slice(0, 20)
          .map((a) => ({ address: maskAddress(a.btc_address), operator: !!a.is_operator,
            ranges_completed: a.ranges_completed,
            contribution_percent: keys ? Math.round(a.contribution_keys / keys * 100 * 10000) / 10000 : 0,
            estimated_share_btc: keys ? Math.round(a.contribution_keys / keys * 0.70 * 7.1 * 1e8) / 1e8 : 0 })),
      };
    },
    async accountIdByAddress(btc_address) {
      const a = [...accounts.values()].find((x) => x.btc_address === btc_address);
      return a ? a.id : null;
    },
    async accountDetail(accountId, now = Math.floor(Date.now() / 1000)) {
      const a = accounts.get(accountId);
      if (!a) return null;
      // Semua klaim aktif + 20 riwayat terbaru: klaim aktif tidak boleh
      // hilang hanya karena riwayat selesai sudah lebih dari 20.
      const sorted = sortClaimsActiveFirst(
        [...claims.values()].filter((c) => c.account_id === accountId), now);
      return accountShape(a,
        [...tokens.values()].filter((t) => t.account_id === accountId),
        [...sorted.filter((c) => isLiveActiveClaim(c, now)),
          ...sorted.filter((c) => !isLiveActiveClaim(c, now)).slice(0, 20)],
        [...machines.values()].filter((m) => m.account_id === accountId), now);
    },
  };
}

let d1ProofTargetsMigratedFor = null;
async function ensureProofTargetsColumn(db) {
  // Migrasi mandiri: D1 produksi lama belum punya kolom proof_targets.
  // ALTER gagal "duplicate column" bila sudah ada -> abaikan.
  if (d1ProofTargetsMigratedFor === db) return;
  try {
    await db.prepare("ALTER TABLE claims ADD COLUMN proof_targets TEXT").run();
  } catch (e) {
    if (!/duplicate column|already exists/i.test(String(e && e.message))) throw e;
  }
  d1ProofTargetsMigratedFor = db;
}
let d1MachinesMigratedFor = null;
async function ensureMachinesTable(db) {
  // Migrasi mandiri: D1 produksi lama belum punya tabel machines.
  if (d1MachinesMigratedFor === db) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS machines (
      account_id INTEGER NOT NULL, token_id INTEGER NOT NULL,
      machine_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',
      kind TEXT NOT NULL DEFAULT 'install',
      client_version TEXT NOT NULL DEFAULT '',
      last_seen_at INTEGER NOT NULL,
      reported_speed INTEGER NOT NULL DEFAULT 0,
      claim_id INTEGER, proof_found INTEGER, keys_done INTEGER,
      created_at INTEGER NOT NULL,
      PRIMARY KEY(account_id, machine_id))`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_machines_account
      ON machines(account_id, last_seen_at)`),
  ]);
  d1MachinesMigratedFor = db;
}
let d1KeySamplesMigratedFor = null;
async function ensureKeySamplesColumn(db) {
  // Migrasi mandiri: D1 produksi lama belum punya kolom sampel key.
  if (d1KeySamplesMigratedFor === db) return;
  try {
    await db.prepare("ALTER TABLE worker_tokens ADD COLUMN last_key_samples TEXT").run();
  } catch (e) {
    if (!/duplicate column|already exists/i.test(String(e && e.message))) throw e;
  }
  d1KeySamplesMigratedFor = db;
}
export function createD1Store(db) {
  const one = async (sql, ...bind) => db.prepare(sql).bind(...bind).first();
  const all = async (sql, ...bind) => (await db.prepare(sql).bind(...bind).all()).results;
  const run = async (sql, ...bind) => db.prepare(sql).bind(...bind).run();
  const nowSec = () => Math.floor(Date.now() / 1000);
  return {
    async upsertAccount({ id, btc_address, is_operator = 0, contribution_keys = 0, ranges_completed = 0 }) {
      // Penyatuan per alamat BTC (lihat memory store): akun alamat yang
      // sudah ada menang; akun id lain digabung ke dalamnya.
      const byAddr = await one("SELECT * FROM accounts WHERE btc_address=?", btc_address);
      const byId = id ? await one("SELECT * FROM accounts WHERE id=?", id) : null;
      if (byAddr && byId && byAddr.id !== byId.id) {
        await ensureMachinesTable(db);
        await db.batch([
          db.prepare(`UPDATE accounts SET contribution_keys=contribution_keys+?,
            ranges_completed=ranges_completed+?, is_operator=? WHERE id=?`)
            .bind(byId.contribution_keys, byId.ranges_completed,
              is_operator ? 1 : byAddr.is_operator, byAddr.id),
          db.prepare("UPDATE claims SET account_id=? WHERE account_id=?").bind(byAddr.id, byId.id),
          db.prepare("UPDATE worker_tokens SET account_id=? WHERE account_id=?").bind(byAddr.id, byId.id),
          db.prepare("UPDATE found_reports SET account_id=? WHERE account_id=?").bind(byAddr.id, byId.id),
          db.prepare(`INSERT OR IGNORE INTO machines
            SELECT ?,token_id,machine_id,name,kind,client_version,last_seen_at,
              reported_speed,claim_id,proof_found,keys_done,created_at
            FROM machines WHERE account_id=?`).bind(byAddr.id, byId.id),
          db.prepare("DELETE FROM machines WHERE account_id=?").bind(byId.id),
          db.prepare("DELETE FROM accounts WHERE id=?").bind(byId.id),
        ]);
        return one("SELECT * FROM accounts WHERE id=?", byAddr.id);
      }
      if (byAddr) {
        await run("UPDATE accounts SET is_operator=? WHERE id=?",
          is_operator ? 1 : 0, byAddr.id);
        return one("SELECT * FROM accounts WHERE id=?", byAddr.id);
      }
      if (byId) {
        await run("UPDATE accounts SET btc_address=?,is_operator=? WHERE id=?",
          btc_address, is_operator ? 1 : 0, byId.id);
        return one("SELECT * FROM accounts WHERE id=?", byId.id);
      }
      if (id) {
        await run(`INSERT INTO accounts(id,btc_address,is_operator,contribution_keys,ranges_completed,created_at)
          VALUES(?,?,?,?,?,?)`, id, btc_address, is_operator ? 1 : 0,
          contribution_keys, ranges_completed, nowSec());
        return one("SELECT * FROM accounts WHERE id=?", id);
      }
      await run(`INSERT INTO accounts(btc_address,is_operator,contribution_keys,ranges_completed,created_at)
        VALUES(?,?,?,?,?) ON CONFLICT(btc_address) DO NOTHING`,
        btc_address, is_operator ? 1 : 0, contribution_keys, ranges_completed, nowSec());
      return one("SELECT * FROM accounts WHERE btc_address=?", btc_address);
    },
    async getOrCreateAddressAccount(btc_address) {
      await run(`INSERT INTO accounts(btc_address,is_operator,contribution_keys,ranges_completed,created_at)
        VALUES(?,0,0,0,?) ON CONFLICT(btc_address) DO NOTHING`, btc_address, nowSec());
      return one("SELECT * FROM accounts WHERE btc_address=?", btc_address);
    },
    async webToken(accountId) {
      let t = await one(`SELECT * FROM worker_tokens
        WHERE account_id=? AND label='web-address' AND revoked=0 ORDER BY id LIMIT 1`, accountId);
      if (!t) {
        await run(`INSERT INTO worker_tokens(account_id,token_hash,label,revoked,created_at)
          VALUES(?,?,'web-address',0,?)`,
          accountId, bytesToHex(randomBytes(32)), nowSec());
        t = await one(`SELECT * FROM worker_tokens
          WHERE account_id=? AND label='web-address' AND revoked=0 ORDER BY id LIMIT 1`, accountId);
      }
      return t;
    },
    async accountHistory(btc_address, now) {
      const a = await one("SELECT * FROM accounts WHERE btc_address=?", btc_address);
      if (!a) return null;
      const total = (await one("SELECT COALESCE(SUM(contribution_keys),0) AS n FROM accounts")).n;
      const mini = (await one(`SELECT COUNT(*) AS n FROM claims
        WHERE account_id=? AND status='completed' AND chunk_idx>=${BROWSER_CHUNK_OFFSET}`, a.id)).n;
      const active = (await one(`SELECT COUNT(*) AS n FROM claims
        WHERE account_id=? AND status='active' AND expires_at>? AND chunk_idx>=${BROWSER_CHUNK_OFFSET}`,
        a.id, now)).n;
      return historyShape(a, total, mini, active > 0);
    },
    async upsertToken({ account_id, token_hash, label = "", revoked = 0 }) {
      await run(`INSERT INTO worker_tokens(account_id,token_hash,label,revoked,created_at) VALUES(?,?,?,?,?)
        ON CONFLICT(token_hash) DO UPDATE SET account_id=excluded.account_id,label=excluded.label,revoked=excluded.revoked`,
        account_id, token_hash, label, revoked ? 1 : 0, nowSec());
      return one("SELECT * FROM worker_tokens WHERE token_hash=?", token_hash);
    },
    async authByTokenHash(hash) {
      return one(`SELECT t.id AS token_id, t.account_id, a.btc_address, a.is_operator
        FROM worker_tokens t JOIN accounts a ON a.id=t.account_id
        WHERE t.token_hash=? AND t.revoked=0`, hash);
    },
    async countActiveClaims(accountId, now, browser) {
      const kind = browser === undefined ? "" :
        browser ? ` AND chunk_idx>=${BROWSER_CHUNK_OFFSET}` : ` AND chunk_idx<${BROWSER_CHUNK_OFFSET}`;
      const r = await one("SELECT COUNT(*) AS n FROM claims WHERE account_id=? AND status='active' AND expires_at>?" + kind, accountId, now);
      return r.n;
    },
    async expireClaims(now) {
      await run("UPDATE claims SET status='expired' WHERE status='active' AND expires_at<=?", now);
    },
    async chunkTaken(chunkIdx, now) {
      const r = await one(`SELECT COUNT(*) AS n FROM claims WHERE chunk_idx=?
        AND (status='completed' OR (status='active' AND expires_at>?))`, chunkIdx, now);
      return r.n > 0;
    },
    async insertClaim(c, proofKeyHashes, proofTargets = null) {
      await ensureProofTargetsColumn(db);
      // Indeks unik parsial (schema.sql) menolak chunk aktif/selesai ganda;
      // batch D1 atomik: klaim + hash proof masuk bersama atau tidak sama sekali.
      // proof_targets = JSON hash160 target proof (bukan proof key), agar
      // klaim browser aktif bisa dikirim ulang ke perangkat baru.
      const stmts = [db.prepare(`INSERT INTO claims(account_id,token_id,chunk_idx,nonce,proof_hash,status,claimed_at,expires_at,proof_targets)
        VALUES(?,?,?,?,?,'active',?,?,?)`)
        .bind(c.account_id, c.token_id, c.chunk_idx, c.nonce, c.proof_hash, c.claimed_at, c.expires_at,
          proofTargets ? JSON.stringify(proofTargets) : null)];
      for (const h of proofKeyHashes) {
        stmts.push(db.prepare(
          "INSERT INTO claim_proofs(claim_id,proof_key_hash) VALUES((SELECT MAX(id) FROM claims),?)").bind(h));
      }
      const res = await db.batch(stmts);
      return res[0].meta.last_row_id;
    },
    async getClaim(id, accountId) {
      return one("SELECT * FROM claims WHERE id=? AND account_id=?", id, accountId);
    },
    async getClaimAny(id) {
      return one("SELECT * FROM claims WHERE id=?", id);
    },
    async getProofHashes(claimId) {
      return (await all("SELECT proof_key_hash FROM claim_proofs WHERE claim_id=?", claimId))
        .map((r) => r.proof_key_hash);
    },
    async getActiveBrowserClaim(accountId, now) {
      await ensureProofTargetsColumn(db);
      return one(`SELECT * FROM claims WHERE account_id=? AND status='active'
        AND expires_at>? AND chunk_idx>=${BROWSER_CHUNK_OFFSET}
        ORDER BY id DESC LIMIT 1`, accountId, now);
    },
    async resumeClaim(id, tokenId, expiresAt) {
      const r = await run(`UPDATE claims SET token_id=?,expires_at=?
        WHERE id=? AND status='active'`, tokenId, expiresAt, id);
      return r.meta.changes === 1;
    },
    async expireClaim(id) {
      await run("UPDATE claims SET status='expired' WHERE id=? AND status='active'", id);
    },
    async completeClaim(id, accountId, keysCredited, now, rangesIncrement = 1) {
      // credit_token acak mengikat kredit ke transisi klaim ini saja,
      // jadi submit ganda/race tidak bisa mengkredit dua kali.
      const creditToken = bytesToHex(randomBytes(16));
      const res = await db.batch([
        db.prepare(`UPDATE claims SET status='completed',completed_at=?,credited=1,credit_token=?,account_id=?
          WHERE id=? AND status='active' AND credited=0`).bind(now, creditToken, accountId, id),
        db.prepare(`UPDATE accounts SET contribution_keys=contribution_keys+?,ranges_completed=ranges_completed+?
          WHERE id=? AND EXISTS(SELECT 1 FROM claims WHERE id=? AND credit_token=?)`)
          .bind(keysCredited, rangesIncrement, accountId, id, creditToken),
      ]);
      return res[0].meta.changes === 1;
    },
    async heartbeat(auth, speed, now, keySamples = [], machine = null, progress = null) {
      await ensureKeySamplesColumn(db);
      const spd = Math.max(0, speed | 0);
      const stmts = [keySamples.length
        ? db.prepare(`UPDATE worker_tokens SET last_seen_at=?,reported_speed=?,
            last_key_samples=? WHERE id=?`)
            .bind(now, spd, JSON.stringify(keySamples), auth.token_id)
        : db.prepare("UPDATE worker_tokens SET last_seen_at=?,reported_speed=? WHERE id=?")
            .bind(now, spd, auth.token_id)];
      if (machine) {
        await ensureMachinesTable(db);
        stmts.push(db.prepare(`INSERT INTO machines(account_id,token_id,machine_id,
            name,kind,client_version,last_seen_at,reported_speed,claim_id,
            proof_found,keys_done,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(account_id,machine_id) DO UPDATE SET
            token_id=excluded.token_id,name=excluded.name,kind=excluded.kind,
            client_version=excluded.client_version,
            last_seen_at=excluded.last_seen_at,
            reported_speed=excluded.reported_speed,
            claim_id=excluded.claim_id,proof_found=excluded.proof_found,
            keys_done=excluded.keys_done`)
          .bind(auth.account_id, auth.token_id, machine.machine_id, machine.name,
            machine.kind, machine.client_version, now, spd,
            progress ? progress.claim_id : null,
            progress ? progress.proof_found : null,
            progress ? progress.keys_done : null, now));
      }
      await db.batch(stmts);
    },
    async insertFound(accountId, claimId, ciphertext, now) {
      const r = await run("INSERT INTO found_reports(account_id,claim_id,ciphertext,created_at) VALUES(?,?,?,?)",
        accountId, claimId, ciphertext, now);
      return r.meta.last_row_id;
    },
    async listFound(limit = 20) {
      return all("SELECT id,account_id,claim_id,ciphertext,created_at FROM found_reports ORDER BY id DESC LIMIT ?", limit);
    },
    async stats(now) {
      const ranges = (await one(`SELECT COUNT(*) AS n FROM claims WHERE status='completed' AND chunk_idx<${BROWSER_CHUNK_OFFSET}`)).n;
      const browserRanges = (await one(`SELECT COUNT(*) AS n FROM claims WHERE status='completed' AND chunk_idx>=${BROWSER_CHUNK_OFFSET}`)).n;
      const keys = (await one("SELECT COALESCE(SUM(contribution_keys),0) AS n FROM accounts")).n;
      const online = await one(`SELECT COUNT(*) AS n, COALESCE(SUM(reported_speed),0) AS speed
        FROM worker_tokens WHERE revoked=0 AND last_seen_at>=?`, now - 600);
      const accounts = (await one("SELECT COUNT(*) AS n FROM accounts")).n;
      const topRows = keys > 0 ? await all(`SELECT btc_address,contribution_keys,ranges_completed,is_operator
        FROM accounts WHERE contribution_keys>0 ORDER BY contribution_keys DESC LIMIT 20`) : [];
      const claimRows = await all(`SELECT chunk_idx,status FROM claims
        WHERE status='completed' OR (status='active' AND expires_at>?)
        ORDER BY id DESC LIMIT 48`, now);
      await ensureKeySamplesColumn(db);
      const sampleRows = await all(`SELECT last_key_samples,last_seen_at
        FROM worker_tokens WHERE revoked=0 AND last_seen_at>=?
        AND last_key_samples IS NOT NULL ORDER BY last_seen_at DESC LIMIT 50`,
        now - 900);
      return { ranges_completed: ranges, browser_ranges_completed: browserRanges,
        keys_verified: keys, claim_prefixes: claimPrefixes(claimRows),
        key_samples: aggregateKeySamples(sampleRows, now),
        workers_online: online.n,
        pool_speed: online.speed, accounts,
        top: topRows.map((a) => ({ address: maskAddress(a.btc_address), operator: !!a.is_operator,
          ranges_completed: a.ranges_completed,
          contribution_percent: Math.round(a.contribution_keys / keys * 100 * 10000) / 10000,
          estimated_share_btc: Math.round(a.contribution_keys / keys * 0.70 * 7.1 * 1e8) / 1e8 })) };
    },
    async accountIdByAddress(btc_address) {
      const a = await one("SELECT id FROM accounts WHERE btc_address=?", btc_address);
      return a ? a.id : null;
    },
    async accountDetail(accountId, now = Math.floor(Date.now() / 1000)) {
      const a = await one("SELECT * FROM accounts WHERE id=?", accountId);
      if (!a) return null;
      await ensureMachinesTable(db);
      const tokens = await all(`SELECT id,label,revoked,last_seen_at,reported_speed
        FROM worker_tokens WHERE account_id=? ORDER BY id DESC`, accountId);
      // Semua klaim aktif + 20 riwayat terbaru (dua query ringan khusus
      // halaman akun): klaim aktif lama tidak terdorong keluar LIMIT 20
      // oleh riwayat browser selesai yang panjang.
      const claimCols = "id,status,chunk_idx,claimed_at,expires_at,completed_at";
      const activeClaims = await all(`SELECT ${claimCols} FROM claims
        WHERE account_id=? AND status='active' AND expires_at>?
        ORDER BY id DESC`, accountId, now);
      const historyClaims = await all(`SELECT ${claimCols} FROM claims
        WHERE account_id=? AND NOT (status='active' AND expires_at>?)
        ORDER BY id DESC LIMIT 20`, accountId, now);
      const claims = [...activeClaims, ...historyClaims];
      const machines = await all(`SELECT name,kind,client_version,last_seen_at,
        reported_speed,claim_id,proof_found,keys_done
        FROM machines WHERE account_id=? ORDER BY last_seen_at DESC LIMIT 200`,
        accountId);
      return accountShape(a, tokens, claims, machines, now);
    },
  };
}

// ---------- logika pool ----------
// Awalan publik klaim: 3 digit hex pertama awal range (mis. 0x401…).
// Itu ember selebar 2^60 key dari rentang 2^70 — membuktikan klaim
// nyata tersebar acak (401/501/601/701…) tanpa membuka range utuh
// worker (2^40) apalagi posisi scan di dalamnya.
export function claimPrefix(chunkIdx) {
  return "0x" + chunkStart(chunkIdx).toString(16).padStart(18, "0").slice(0, 3) + "…";
}
export function claimPrefixes(rows) {
  const seen = new Set(), out = [];
  for (const c of rows) {
    const item = { prefix: claimPrefix(c.chunk_idx),
      status: c.status === "completed" ? "completed" : "active",
      browser: isBrowserChunk(c.chunk_idx) };
    const key = item.prefix + "|" + item.status + "|" + item.browser;
    if (seen.has(key)) continue;
    seen.add(key); out.push(item);
    if (out.length >= 12) break;
  }
  return out;
}
// Sampel key asli yang baru discan worker, dikirim menumpang heartbeat
// yang sudah ada (tanpa request baru). HANYA bentuk terpotong
// 0x401…a91f yang diterima server: key utuh / range utuh ditolak
// (dibuang), jadi posisi persis di dalam range worker tidak terbuka.
// Awalan 3 digit = ember 2^60 key; ekor 4 digit membuktikan key nyata
// yang baru dilewati scanner, bukan karangan terminal.
export const KEY_SAMPLE_RE = /^0x[4-7][0-9a-f]{2}\u2026[0-9a-f]{4}$/;
export function sanitizeKeySamples(input, browser, now) {
  if (!Array.isArray(input)) return [];
  const seen = new Set(), out = [];
  for (const raw of input) {
    const key = String(raw || "").trim().toLowerCase();
    if (!KEY_SAMPLE_RE.test(key) || seen.has(key)) continue;
    seen.add(key);
    out.push({ key, browser: !!browser, at: now });
    if (out.length >= 6) break;
  }
  return out;
}
export function aggregateKeySamples(rows, now) {
  const items = [];
  for (const r of rows || []) {
    if (!r || !(r.last_seen_at >= now - 900)) continue;
    let list = r.key_samples;
    if (!list && r.last_key_samples) {
      try { list = JSON.parse(r.last_key_samples); } catch { list = null; }
    }
    if (!Array.isArray(list)) continue;
    for (const it of list) {
      if (it && KEY_SAMPLE_RE.test(String(it.key || ""))) {
        items.push({ key: it.key, browser: !!it.browser,
          at: Number(it.at || r.last_seen_at) });
      }
    }
  }
  items.sort((a, b) => b.at - a.at);
  const seen = new Set(), out = [];
  for (const it of items) {
    if (seen.has(it.key)) continue;
    seen.add(it.key); out.push(it);
    if (out.length >= 12) break;
  }
  return out;
}
export function chunkStart(chunkIdx) {
  if (isBrowserChunk(chunkIdx)) {
    const mini = BigInt(chunkIdx) - BigInt(BROWSER_CHUNK_OFFSET);
    const reservedStart = BASE + (BigInt(NORMAL_CHUNKS) << BigInt(RANGE_SIZE_EXP));
    return reservedStart + (mini << BigInt(BROWSER_RANGE_EXP));
  }
  return BASE + (BigInt(chunkIdx) << BigInt(RANGE_SIZE_EXP));
}
export async function combinedProof(nonceHex, proofKeysHex) {
  const keys = proofKeysHex.map((k) => k.toLowerCase().padStart(64, "0")).sort();
  const parts = [hexToBytes(nonceHex), ...keys.map(hexToBytes)];
  const buf = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) { buf.set(p, off); off += p.length; }
  return sha256Hex(buf);
}

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function claimRange(store, auth, now, browser = false) {
  await store.expireClaims(now);
  if (browser) {
    // Satu klaim browser aktif per akun; tidak memakan jatah client
    // install. Pindah HP/perangkat dengan alamat BTC yang sama TIDAK
    // ditolak: klaim aktif yang sama dikirim ulang (diambil alih
    // perangkat baru, kedaluwarsa diperpanjang). Perangkat lama yang
    // masih scan range sama tidak masalah: submit pertama yang valid
    // yang dikredit, submit berikutnya ditolak sudah-diproses.
    const active = await store.getActiveBrowserClaim(auth.account_id, now);
    if (active) {
      let targets = null;
      try { targets = JSON.parse(active.proof_targets || "null"); } catch { targets = null; }
      if (Array.isArray(targets) && targets.length === PROOF_COUNT) {
        const expires = now + BROWSER_CLAIM_EXPIRY_SEC;
        await store.resumeClaim(active.id, auth.token_id, expires);
        return {
          claim_id: active.id, puzzle: PUZZLE, target_hash160: TARGET_HASH160,
          mode: "browser", resumed: true,
          range_start_hex: chunkStart(active.chunk_idx).toString(16),
          range_size_exp: BROWSER_RANGE_EXP,
          range_size_keys: BROWSER_KEYS_PER_RANGE, nonce: active.nonce,
          expires_at: expires, proof_targets_hash160: targets,
        };
      }
      // Klaim lama sebelum proof_targets disimpan: tidak bisa dikirim
      // ulang, kedaluwarsakan supaya pengguna tidak macet sampai 2 jam,
      // lalu lanjut membuat klaim baru di bawah.
      await store.expireClaim(active.id);
    }
  } else if (await store.countActiveClaims(auth.account_id, now, false) >= MAX_ACTIVE_CLAIMS) {
    throw new HttpError(409, "Batas klaim aktif tercapai, selesaikan dulu range yang ada");
  }
  const rangeExp = browser ? BROWSER_RANGE_EXP : RANGE_SIZE_EXP;
  for (let attempt = 0; attempt < 20; attempt++) {
    let chunkIdx = null;
    for (let i = 0; i < 200 && chunkIdx === null; i++) {
      let cand;
      if (browser) {
        // indeks mini acak 38-bit (CSPRNG) di partisi browser
        const b = randomBytes(5);
        let v = 0;
        for (const x of b) v = v * 256 + x;
        cand = BROWSER_CHUNK_OFFSET + (v % BROWSER_MINI_COUNT);
      } else {
        cand = randomBelow(NORMAL_CHUNKS);
      }
      if (!(await store.chunkTaken(cand, now))) chunkIdx = cand;
    }
    if (chunkIdx === null) throw new HttpError(409, "Tidak menemukan range bebas, coba lagi");
    const start = chunkStart(chunkIdx);
    const offsets = new Set();
    while (offsets.size < PROOF_COUNT) {
      // offset acak di dalam range (CSPRNG)
      const b = randomBytes(5);
      let v = 0n;
      for (const x of b) v = (v << 8n) | BigInt(x);
      offsets.add(v & ((1n << BigInt(rangeExp)) - 1n));
    }
    const proofKeys = [...offsets].map((o) => start + o)
      .sort((a, b) => (a < b ? -1 : 1));
    const proofKeysHex = proofKeys.map((k) => k.toString(16).padStart(64, "0"));
    const nonce = bytesToHex(randomBytes(16));
    const proofHash = await combinedProof(nonce, proofKeysHex);
    const expires = now + (browser ? BROWSER_CLAIM_EXPIRY_SEC : CLAIM_EXPIRY_DAYS * 86400);
    const proofTargets = await hash160OfPrivkeys(proofKeys);
    let claimId;
    try {
      claimId = await store.insertClaim(
        { account_id: auth.account_id, token_id: auth.token_id, chunk_idx: chunkIdx,
          nonce, proof_hash: proofHash, claimed_at: now, expires_at: expires },
        await Promise.all(proofKeysHex.map((k) => sha256Hex(hexToBytes(k)))),
        proofTargets);
    } catch (e) {
      if (/unique|constraint/i.test(String(e && e.message))) continue; // race chunk, coba lagi
      throw e;
    }
    return {
      claim_id: claimId, puzzle: PUZZLE, target_hash160: TARGET_HASH160,
      mode: browser ? "browser" : "install",
      range_start_hex: start.toString(16), range_size_exp: rangeExp,
      range_size_keys: 2 ** rangeExp, nonce, expires_at: expires,
      proof_targets_hash160: proofTargets,
      // proof_keys TIDAK pernah dikirim ke client.
    };
  }
  throw new HttpError(409, "Tidak menemukan range bebas, coba lagi");
}

async function submitProof(store, auth, body, now, browserOnly = false) {
  const claimId = Number(body.claim_id || 0);
  let claim = await store.getClaim(claimId, auth.account_id);
  if (!claim && browserOnly) {
    // Penyelamatan penyatuan histori: klaim mini browser yang dibuat
    // mode token lama (akun token) lalu diselesaikan dari scan.php
    // per alamat BTC. Proof tetap diverifikasi penuh di bawah; kredit
    // masuk ke akun alamat yang submit, jadi progres HP/token lama
    // menyatu ke alamat itu, bukan hilang "Klaim tidak ditemukan".
    // Range install tidak ikut jalur ini (403 di bawah).
    claim = await store.getClaimAny(claimId);
  }
  if (!claim) throw new HttpError(422, "Klaim tidak ditemukan");
  if (browserOnly && !isBrowserChunk(claim.chunk_idx)) {
    throw new HttpError(403, "Jalur alamat BTC hanya untuk range mini browser");
  }
  if (claim.status !== "active") throw new HttpError(422, "Klaim sudah tidak aktif");
  if (claim.expires_at <= now) {
    await store.expireClaim(claimId);
    throw new HttpError(422, "Klaim kedaluwarsa");
  }
  const rawKeys = Array.isArray(body.proof_keys) ? body.proof_keys : [];
  if (rawKeys.length !== PROOF_COUNT) throw new HttpError(422, "Jumlah proof key harus " + PROOF_COUNT);
  const keys = rawKeys.map((k) => String(k).trim().toLowerCase());
  for (const k of keys) {
    if (!/^[0-9a-f]{1,64}$/.test(k)) throw new HttpError(422, "Format proof key salah");
  }
  const padded = keys.map((k) => k.padStart(64, "0"));
  if (new Set(padded).size !== padded.length) throw new HttpError(422, "Proof key duplikat");
  const start = chunkStart(claim.chunk_idx);
  const rangeExp = claimRangeExp(claim.chunk_idx);
  const end = start + (1n << BigInt(rangeExp));
  for (const k of padded) {
    const v = BigInt("0x" + k);
    if (v < start || v >= end) throw new HttpError(422, "Proof key di luar range klaim");
  }
  const stored = (await store.getProofHashes(claimId)).sort();
  const given = (await Promise.all(padded.map((k) => sha256Hex(hexToBytes(k))))).sort();
  if (JSON.stringify(stored) !== JSON.stringify(given)) {
    throw new HttpError(422, "Proof key tidak cocok");
  }
  const combined = String(body.proof || "").trim().toLowerCase();
  if (!timingSafeEqual(claim.proof_hash, combined) ||
      !timingSafeEqual(claim.proof_hash, await combinedProof(claim.nonce, padded))) {
    throw new HttpError(422, "Bukti gabungan SHA256 tidak cocok");
  }
  const keysCredited = 2 ** rangeExp;
  const done = await store.completeClaim(claimId, auth.account_id, keysCredited, now,
    isBrowserChunk(claim.chunk_idx) ? 0 : 1);
  if (!done) throw new HttpError(422, "Klaim sudah diproses");
  return { claim_id: claimId, keys_credited: keysCredited,
           mode: isBrowserChunk(claim.chunk_idx) ? "browser" : "install" };
}

async function publicStats(store, now) {
  const s = await store.stats(now);
  return {
    puzzle: PUZZLE, ranges_completed: s.ranges_completed,
    browser_ranges_completed: s.browser_ranges_completed || 0,
    range_size_keys: KEYS_PER_RANGE, browser_range_size_keys: BROWSER_KEYS_PER_RANGE,
    keys_verified: s.keys_verified,
    claim_prefixes: s.claim_prefixes || [],
    key_samples: s.key_samples || [],
    percent_swept: s.keys_verified / 2 ** 70 * 100,
    workers_online: s.workers_online,
    pool_speed_keys_per_sec: s.pool_speed, accounts: s.accounts,
    operator_share_percent: OPERATOR_SHARE_PERCENT,
    contributor_share_percent: 100 - OPERATOR_SHARE_PERCENT,
    top_contributors: s.top,
  };
}

// ---------- notifikasi Telegram (opsional) ----------
// Aktif hanya bila secret TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID dipasang
// di Worker. Token tidak pernah masuk log/respons. Gagal kirim diam saja.
export async function notifyTelegram(env, text, fetchFn) {
  const token = env && env.TELEGRAM_BOT_TOKEN;
  const chatId = env && env.TELEGRAM_CHAT_ID;
  if (!token || !chatId) return false;
  try {
    const r = await (fetchFn || fetch)(
      "https://api.telegram.org/bot" + token + "/sendMessage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: chatId, text }),
      });
    const d = await r.json().catch(() => ({}));
    return !!d.ok;
  } catch { return false; }
}
function notifyLater(env, ctx, text) {
  const job = notifyTelegram(env, text).catch(() => false);
  if (ctx && ctx.waitUntil) ctx.waitUntil(job);
  return job;
}

// ---------- HTTP ----------
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}

// Rate limit best-effort per isolate (120/menit/token, sama seperti PHP).
const rateBuckets = new Map();
function rateOk(key, now) {
  const win = Math.floor(now / 60);
  const bucket = key + ":" + win;
  const hits = (rateBuckets.get(bucket) || 0) + 1;
  rateBuckets.set(bucket, hits);
  if (rateBuckets.size > 10000) rateBuckets.clear();
  return hits <= 120;
}

const CORS_ORIGINS = new Set([
  "https://btcpuzzle-cpu.my.id",
  "https://www.btcpuzzle-cpu.my.id",
]);
function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  if (!CORS_ORIGINS.has(origin)) return {};
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Worker-Token, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}
export async function handleRequest(request, env, storeOverride, ctx) {
  // Preflight browser (Scan dari Browser + statistik hidup): tanpa auth.
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(request) });
  }
  const res = await handleInner(request, env, storeOverride, ctx);
  const cors = corsHeaders(request);
  if (!Object.keys(cors).length) return res;
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(cors)) headers.set(k, v);
  return new Response(res.body, { status: res.status, headers });
}
async function handleInner(request, env, storeOverride, ctx) {
  const store = storeOverride || (env && env.DB ? createD1Store(env.DB) : createMemoryStore());
  const url = new URL(request.url);
  const path = url.pathname.replace(/\.php$/, "").replace(/\/$/, "") || "/";
  const now = Math.floor(Date.now() / 1000);
  try {
    if (path === "/" || path === "/health") {
      return json({ ok: true, service: "btcpuzzle-cpu-pool-api", puzzle: PUZZLE });
    }
    if (path === "/api/stats" && request.method === "GET") {
      return json({ ok: true, stats: await publicStats(store, now) });
    }

    // --- admin (sinkronisasi dari website PHP / operator) ---
    if (path.startsWith("/admin/")) {
      const given = request.headers.get("X-Admin-Secret") || "";
      const givenHash = await sha256Hex(given);
      // env.ADMIN_SECRET_SHA256 hanya override uji/operator; bawaan hash tertanam.
      const expectedHash = String((env && env.ADMIN_SECRET_SHA256) || ADMIN_SECRET_SHA256).toLowerCase();
      let okAdmin = /^[0-9a-f]{64}$/.test(expectedHash) && timingSafeEqual(givenHash, expectedHash);
      if (!okAdmin && env && env.ADMIN_SECRET) {
        okAdmin = timingSafeEqual(givenHash, await sha256Hex(env.ADMIN_SECRET));
      }
      if (!okAdmin) return json({ error: "Tidak berwenang" }, 401);
      if (path === "/admin/sync-token" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        const tokenHash = String(body.token_hash || "").toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(tokenHash)) return json({ error: "token_hash harus SHA256 hex" }, 422);
        if (!body.btc_address) return json({ error: "btc_address wajib" }, 422);
        const acc = await store.upsertAccount({
          id: body.account_id ? Number(body.account_id) : undefined,
          btc_address: String(body.btc_address),
          is_operator: body.is_operator ? 1 : 0,
          contribution_keys: Number(body.contribution_keys || 0),
          ranges_completed: Number(body.ranges_completed || 0),
        });
        const tok = await store.upsertToken({
          account_id: acc.id, token_hash: tokenHash,
          label: String(body.label || "").slice(0, 80),
          revoked: body.revoked ? 1 : 0,
        });
        return json({ ok: true, account_id: acc.id, token_id: tok.id, revoked: !!tok.revoked });
      }
      if (path === "/admin/found" && request.method === "GET") {
        return json({ ok: true, reports: await store.listFound(20) });
      }
      if (path === "/admin/account" && request.method === "GET") {
        // Per alamat BTC lebih benar sesudah penyatuan akun scan browser
        // (id website bisa beda dari id akun alamat di Worker).
        const byAddr = url.searchParams.get("btc_address");
        const accountId = byAddr ? await store.accountIdByAddress(byAddr)
          : Number(url.searchParams.get("account_id") || 0);
        const detail = accountId ? await store.accountDetail(accountId, now) : null;
        return detail ? json({ ok: true, account: detail })
          : json({ error: "Akun tidak ditemukan" }, 404);
      }
      return json({ error: "Tidak ditemukan" }, 404);
    }

    // --- API scan browser per alamat BTC (scan.php, tanpa token) ---
    // Alamat valid = identitas. Akun dibuat otomatis, token internal
    // server. Orang lain scan atas alamatmu hanya menambah
    // kontribusimu; hadiah dibayar ke alamat itu. Jalur ini hanya bisa
    // klaim range mini browser, tidak bisa klaim range install,
    // mengubah alamat, atau mencabut token pemilik.
    if (path.startsWith("/api/browser/")) {
      if (request.method !== "POST") return json({ error: "Method tidak didukung" }, 405);
      const body = await request.json().catch(() => ({}));
      const address = await normalizeBtcAddress(body.btc_address);
      if (!address) return json({ error: "Alamat BTC tidak valid, periksa lagi tempelannya" }, 422);
      if (address === TARGET_ADDRESS) {
        return json({ error: "Itu alamat puzzle, pakai alamat wallet kamu sendiri (menu Receive/Terima)" }, 422);
      }
      const ip = request.headers.get("CF-Connecting-IP") ||
        (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() || "unknown";
      if (!rateOk("browser:" + ip + ":" + address, now)) {
        return json({ error: "Terlalu banyak permintaan, coba lagi sebentar" }, 429);
      }
      if (path === "/api/browser/history") {
        const hist = await store.accountHistory(address, now);
        return json({ ok: true, exists: !!hist, history: hist || {
          btc_address_masked: maskAddress(address), is_operator: false,
          contribution_keys: 0, ranges_completed: 0, browser_ranges_completed: 0,
          contribution_percent: 0, estimated_share_btc: 0,
          operator_share_percent: OPERATOR_SHARE_PERCENT,
          contributor_share_percent: 100 - OPERATOR_SHARE_PERCENT,
          active_browser_claim: false, created_at: null } });
      }
      if ((path === "/api/browser/claim" || path === "/api/browser/heartbeat") &&
          !officialClientOk(body)) {
        return json({ error: "Client tidak dikenal: muat ulang halaman scan resmi (sidik jari tidak cocok)" }, 403);
      }
      if (path === "/api/browser/claim" &&
          !String(body.client_version || "").startsWith("web-")) {
        return json({ error: "Mode klaim tidak cocok dengan client" }, 403);
      }
      const acc = await store.getOrCreateAddressAccount(address);
      const tok = await store.webToken(acc.id);
      const auth = { token_id: tok.id, account_id: acc.id,
                     btc_address: address, is_operator: acc.is_operator };
      if (path === "/api/browser/claim") {
        return json({ ok: true, claim: await claimRange(store, auth, now, true),
                      history: await store.accountHistory(address, now) });
      }
      if (path === "/api/browser/submit") {
        const res = await submitProof(store, auth, body, now, true);
        return json({ ok: true, ...res,
                      history: await store.accountHistory(address, now) });
      }
      if (path === "/api/browser/heartbeat") {
        await store.heartbeat(auth, Number(body.speed || 0), now,
          sanitizeKeySamples(body.key_samples, true, now),
          sanitizeMachine(body),
          await sanitizeProgress(store, auth, body, now));
        return json({ ok: true });
      }
      if (path === "/api/browser/found") {
        const ciphertext = String(body.ciphertext || "");
        let rawLen = -1;
        try { rawLen = atob(ciphertext).length; } catch { rawLen = -1; }
        if (rawLen < 32 || rawLen > 65536) return json({ error: "Ciphertext tidak valid" }, 422);
        const reportId = await store.insertFound(
          auth.account_id, body.claim_id ? Number(body.claim_id) : null, ciphertext, now);
        notifyLater(env, ctx, "🚨 Laporan temuan terenkripsi masuk ke pool BTC Puzzle CPU (report #" + reportId + ", scan browser). Periksa segera, jangan broadcast publik.");
        return json({ ok: true, report_id: reportId });
      }
      return json({ error: "Tidak ditemukan" }, 404);
    }

    // --- API client (auth token worker) ---
    if (!path.startsWith("/api/")) return json({ error: "Tidak ditemukan" }, 404);
    if (request.method !== "POST") return json({ error: "Method tidak didukung" }, 405);
    let token = request.headers.get("X-Worker-Token") || "";
    if (!token) {
      const m = /Bearer\s+(\S+)/.exec(request.headers.get("Authorization") || "");
      if (m) token = m[1];
    }
    const auth = token ? await store.authByTokenHash(await sha256Hex(token.trim())) : null;
    if (!auth) return json({ error: "Token worker tidak valid atau sudah dicabut" }, 401);
    if (!rateOk("api:" + auth.token_id, now)) {
      return json({ error: "Terlalu banyak permintaan, coba lagi sebentar" }, 429);
    }
    const body = await request.json().catch(() => ({}));
    // Sidik jari client resmi wajib untuk klaim + heartbeat.
    if ((path === "/api/claim" || path === "/api/heartbeat") && !officialClientOk(body)) {
      return json({ error: "Client tidak dikenal: pakai client resmi terbaru dari website (sidik jari binary tidak cocok)" }, 403);
    }
    if (path === "/api/claim") {
      const browser = body.mode === "browser";
      // Mode browser hanya untuk client web resmi, dan sebaliknya.
      if (browser !== String(body.client_version || "").startsWith("web-")) {
        return json({ error: "Mode klaim tidak cocok dengan client" }, 403);
      }
      return json({ ok: true, claim: await claimRange(store, auth, now, browser) });
    }
    if (path === "/api/submit") {
      const res = await submitProof(store, auth, body, now);
      if (res.mode !== "browser") {
        notifyLater(env, ctx, "✅ Range selesai terverifikasi di pool BTC Puzzle CPU (klaim #" + res.claim_id + ").");
      }
      return json({ ok: true, ...res });
    }
    if (path === "/api/heartbeat") {
      await store.heartbeat(auth, Number(body.speed || 0), now,
        sanitizeKeySamples(body.key_samples,
          String(body.client_version || "").startsWith("web-"), now),
        sanitizeMachine(body),
        await sanitizeProgress(store, auth, body, now));
      return json({ ok: true });
    }
    if (path === "/api/found") {
      const ciphertext = String(body.ciphertext || "");
      let rawLen = -1;
      try { rawLen = atob(ciphertext).length; } catch { rawLen = -1; }
      if (rawLen < 32 || rawLen > 65536) return json({ error: "Ciphertext tidak valid" }, 422);
      const reportId = await store.insertFound(
        auth.account_id, body.claim_id ? Number(body.claim_id) : null, ciphertext, now);
      notifyLater(env, ctx, "🚨 Laporan temuan terenkripsi masuk ke pool BTC Puzzle CPU (report #" + reportId + "). Periksa segera, jangan broadcast publik.");
      return json({ ok: true, report_id: reportId });
    }
    return json({ error: "Tidak ditemukan" }, 404);
  } catch (e) {
    if (e instanceof HttpError) return json({ error: e.message }, e.status);
    return json({ error: "Kesalahan server" }, 500);
  }
}

export default {
  fetch(request, env, ctx) { return handleRequest(request, env, undefined, ctx); },
};
