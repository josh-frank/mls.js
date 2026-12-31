/* mls.js - a minimal, dependency-free MLS (RFC 9420) sketch on WebCrypto.
 * Ciphersuite 0x0001 only. UNREVIEWED AND INCOMPLETE: do not protect real data with it.
 * Loads with require() or a plain <script> tag (global `mls`). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.mls = factory();
})(typeof self !== 'undefined' ? self : this, function () {
'use strict';

const subtle = globalThis.crypto.subtle;
const SUITE = 0x0001; // MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
const NH = 32, NK = 16, NN = 12;

/* ---------- bytes and wire encoding (RFC 9420 section 2.1) ---------- */
const enc = new TextEncoder();
const utf8 = s => enc.encode(s);
const empty = new Uint8Array(0);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
function uint(value, size) {
  if (!Number.isSafeInteger(value) || value < 0 || value >= 2 ** (8 * size))
    throw new RangeError('integer out of range');
  const out = new Uint8Array(size);
  for (let i = size - 1; i >= 0; i--) { out[i] = value % 256; value = Math.floor(value / 256); }
  return out;
}
const u8 = v => uint(v, 1), u16 = v => uint(v, 2), u32 = v => uint(v, 4);
function u64(v) {
  v = BigInt(v);
  if (v < 0n || v >> 64n) throw new RangeError('integer out of range');
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v);
  return out;
}
function varint(n) {
  if (!Number.isSafeInteger(n) || n < 0 || n >= 2 ** 30) throw new RangeError('bad length');
  if (n < 0x40) return u8(n);
  if (n < 0x4000) return u16(n + 0x4000);
  return u32(n + 0x80000000);
}
const vec = bytes => concat(varint(bytes.length), bytes); // opaque<V>

class Reader {
  constructor(bytes) { this.b = bytes; this.i = 0; }
  take(n) {
    if (this.i + n > this.b.length) throw new Error('truncated input');
    return this.b.subarray(this.i, this.i += n);
  }
  uint(size) { return this.take(size).reduce((v, x) => v * 256 + x, 0); }
  varint() {
    const first = this.uint(1), prefix = first >> 6;
    if (prefix === 3) throw new Error('invalid length prefix');
    let v = first & 0x3f;
    for (let i = 1; i < 1 << prefix; i++) v = v * 256 + this.uint(1);
    if ((prefix === 1 && v < 0x40) || (prefix === 2 && v < 0x4000))
      throw new Error('non-minimal length');
    return v;
  }
  vec() { return this.take(this.varint()); }
  end() { if (this.i !== this.b.length) throw new Error('trailing bytes'); }
}

/* ---------- primitives ---------- */
const hash = async data => new Uint8Array(await subtle.digest('SHA-256', data));

async function hmac(key, data) {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}
// HKDF is split by hand: WebCrypto only offers Extract+Expand as one step.
const extract = (salt, ikm) => hmac(salt.length ? salt : new Uint8Array(NH), ikm);
async function expand(prk, info, length) {
  if (length > 255 * NH) throw new RangeError('expand too long');
  const out = new Uint8Array(length);
  let t = empty;
  for (let i = 1, at = 0; at < length; i++, at += NH) {
    t = await hmac(prk, concat(t, info, u8(i)));
    out.set(t.subarray(0, length - at), at);
  }
  return out;
}

async function aead(mode, key, nonce, aad, data) {
  const k = await subtle.importKey('raw', key, 'AES-GCM', false, [mode]);
  return new Uint8Array(await subtle[mode]({ name: 'AES-GCM', iv: nonce, additionalData: aad }, k, data));
}

// WebCrypto takes raw public keys, but raw private keys need a PKCS#8 wrapper.
const fromHex = h => Uint8Array.from(h.match(/../g) || [], x => parseInt(x, 16));
const PKCS8_X25519 = fromHex('302e020100300506032b656e04220420');
const PKCS8_ED25519 = fromHex('302e020100300506032b657004220420');
function privateKey(prefix, raw, name, usages, extractable = false) {
  if (raw.length !== 32) throw new Error('private key must be 32 bytes');
  return subtle.importKey('pkcs8', concat(prefix, raw), { name }, extractable, usages);
}

async function x25519PublicKey(priv) {
  const k = await privateKey(PKCS8_X25519, priv, 'X25519', ['deriveBits'], true);
  const { x } = await subtle.exportKey('jwk', k);
  return Uint8Array.from(atob(x.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
}
async function dh(priv, pub) {
  const sk = await privateKey(PKCS8_X25519, priv, 'X25519', ['deriveBits']);
  const pk = await subtle.importKey('raw', pub, { name: 'X25519' }, false, []);
  const out = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pk }, sk, 256));
  // RFC 9180 7.1.4: reject the all-zero output (not every engine does it for us)
  if (out.every(b => b === 0)) throw new Error('invalid X25519 public key');
  return out;
}

/* ---------- HPKE, base mode only (RFC 9180) ---------- */
const KEM_ID = concat(utf8('KEM'), u16(0x0020));
const HPKE_ID = concat(utf8('HPKE'), u16(0x0020), u16(0x0001), u16(0x0001));
const labeledExtract = (id, salt, label, ikm) => extract(salt, concat(utf8('HPKE-v1'), id, utf8(label), ikm));
const labeledExpand = (id, prk, label, info, len) =>
  expand(prk, concat(u16(len), utf8('HPKE-v1'), id, utf8(label), info), len);

async function deriveKeyPair(ikm) {
  const prk = await labeledExtract(KEM_ID, empty, 'dkp_prk', ikm);
  const priv = await labeledExpand(KEM_ID, prk, 'sk', empty, 32);
  return { priv, pub: await x25519PublicKey(priv) };
}
async function kemSecret(dhOut, kemContext) {
  const prk = await labeledExtract(KEM_ID, empty, 'eae_prk', dhOut);
  return labeledExpand(KEM_ID, prk, 'shared_secret', kemContext, NH);
}
async function hpkeContext(shared, info) {
  const ctx = concat(u8(0),
    await labeledExtract(HPKE_ID, empty, 'psk_id_hash', empty),
    await labeledExtract(HPKE_ID, empty, 'info_hash', info));
  const secret = await labeledExtract(HPKE_ID, shared, 'secret', empty);
  return {
    key: await labeledExpand(HPKE_ID, secret, 'key', ctx, NK),
    nonce: await labeledExpand(HPKE_ID, secret, 'base_nonce', ctx, NN),
  };
}
async function hpkeSeal(pub, info, aad, plaintext) {
  const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const kemOutput = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const pk = await subtle.importKey('raw', pub, { name: 'X25519' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pk }, eph.privateKey, 256));
  if (shared.every(b => b === 0)) throw new Error('invalid X25519 public key');
  const { key, nonce } = await hpkeContext(await kemSecret(shared, concat(kemOutput, pub)), info);
  return { kemOutput, ciphertext: await aead('encrypt', key, nonce, aad, plaintext) };
}
async function hpkeOpen(priv, kemOutput, info, aad, ciphertext) {
  const pub = await x25519PublicKey(priv);
  const shared = await kemSecret(await dh(priv, kemOutput), concat(kemOutput, pub));
  const { key, nonce } = await hpkeContext(shared, info);
  return aead('decrypt', key, nonce, aad, ciphertext);
}

/* ---------- MLS labelled operations (RFC 9420 section 5) ---------- */
const label = l => vec(utf8('MLS 1.0 ' + l));
const expandWithLabel = (secret, l, context, len) =>
  expand(secret, concat(u16(len), label(l), vec(context)), len);
const deriveSecret = (secret, l) => expandWithLabel(secret, l, empty, NH);
const deriveTreeSecret = (secret, l, generation, len) => expandWithLabel(secret, l, u32(generation), len);
const refHash = (l, value) => hash(concat(vec(utf8(l)), vec(value)));

async function signWithLabel(priv, l, content) {
  const k = await privateKey(PKCS8_ED25519, priv, 'Ed25519', ['sign']);
  return new Uint8Array(await subtle.sign('Ed25519', k, concat(label(l), vec(content))));
}
async function verifyWithLabel(pub, l, content, signature) {
  const k = await subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
  return subtle.verify('Ed25519', k, signature, concat(label(l), vec(content)));
}
const encryptContext = (l, context) => concat(label(l), vec(context));
const encryptWithLabel = (pub, l, context, plaintext) =>
  hpkeSeal(pub, encryptContext(l, context), empty, plaintext);
const decryptWithLabel = (priv, l, context, kemOutput, ciphertext) =>
  hpkeOpen(priv, kemOutput, encryptContext(l, context), empty, ciphertext);

/* ---------- array-based tree math (appendix C) ---------- */
const level = x => { let k = 0; while (Math.floor(x / 2 ** k) % 2 === 1) k++; return k; };
const tree = {
  width: n => n === 0 ? 0 : 2 * (n - 1) + 1,
  root(n) { const w = tree.width(n); let p = 1; while (p * 2 <= w) p *= 2; return p - 1; },
  left(x) { const k = level(x); return k ? x - 2 ** (k - 1) : null; },
  right(x) { const k = level(x); return k ? x + 2 ** (k - 1) : null; },
  parent(x, n) {
    if (x === tree.root(n)) return null;
    const step = 2 ** level(x);
    return Math.floor(x / (step * 2)) % 2 ? x - step : x + step;
  },
  sibling(x, n) {
    const p = tree.parent(x, n);
    if (p === null) return null;
    return x < p ? tree.right(p) : tree.left(p);
  },
};

/* ---------- key schedule (section 8) ---------- */
function encodeGroupContext(g) {
  return concat(u16(1), u16(SUITE), vec(g.groupId), u64(g.epoch),
    vec(g.treeHash), vec(g.confirmedTranscriptHash), vec(g.extensions || empty));
}
async function keySchedule({ initSecret, commitSecret, pskSecret, groupContext }) {
  const joinerSecret = await expandWithLabel(
    await extract(initSecret, commitSecret), 'joiner', groupContext, NH);
  const member = await extract(joinerSecret, pskSecret || new Uint8Array(NH));
  const epochSecret = await expandWithLabel(member, 'epoch', groupContext, NH);
  const out = { joinerSecret, welcomeSecret: await deriveSecret(member, 'welcome') };
  const names = {
    initSecret: 'init', senderDataSecret: 'sender data', encryptionSecret: 'encryption',
    exporterSecret: 'exporter', externalSecret: 'external', confirmationKey: 'confirm',
    membershipKey: 'membership', resumptionPsk: 'resumption', epochAuthenticator: 'authentication',
  };
  for (const [name, l] of Object.entries(names)) out[name] = await deriveSecret(epochSecret, l);
  return out;
}
const exportSecret = async (exporterSecret, l, context, len) =>
  expandWithLabel(await deriveSecret(exporterSecret, l), 'exported', await hash(context), len);

/* ---------- secret tree (section 9) ----------
 * Stateless, so it matches the vectors but gives NO forward secrecy yet.
 * The real one must cache ratchet state and delete secrets as it consumes them. */
async function messageKey(encryptionSecret, nLeaves, leaf, type, generation) {
  if (leaf < 0 || leaf >= nLeaves) throw new RangeError('no such leaf');
  if (type !== 'handshake' && type !== 'application') throw new Error('bad ratchet type');
  const target = leaf * 2;
  let node = tree.root(nLeaves), secret = encryptionSecret;
  while (node !== target) {
    const goLeft = target < node;
    secret = await expandWithLabel(secret, 'tree', utf8(goLeft ? 'left' : 'right'), NH);
    node = goLeft ? tree.left(node) : tree.right(node);
  }
  secret = await expandWithLabel(secret, type, empty, NH);
  for (let g = 0; g < generation; g++) secret = await deriveTreeSecret(secret, 'secret', g, NH);
  return {
    key: await deriveTreeSecret(secret, 'key', generation, NK),
    nonce: await deriveTreeSecret(secret, 'nonce', generation, NN),
  };
}
async function senderDataKey(senderDataSecret, ciphertext) {
  const sample = ciphertext.subarray(0, NH);
  return {
    key: await expandWithLabel(senderDataSecret, 'key', sample, NK),
    nonce: await expandWithLabel(senderDataSecret, 'nonce', sample, NN),
  };
}

/* ---------- public API: the shape we are aiming for ---------- */
const todo = what => async () => { throw new Error('mls.js: ' + what + ' is not implemented yet'); };
const createKeyPackage = todo('createKeyPackage');   // (identity) -> { keyPackage, privateKeys }
const createGroup = todo('createGroup');             // (groupId, me) -> Group
const joinGroup = todo('joinGroup');                 // (welcome, me) -> Group
// Group (immutable; each call resolves to a NEW state):
//   commit({ add, remove, update }) -> { group, commit, welcome }
//   process(message)                -> { group, data? }
//   encrypt(bytes)                  -> { group, message }

return {
  createKeyPackage, createGroup, joinGroup,
  // exposed for tests while sketching
  internal: {
    concat, vec, u16, u32, u64, Reader, varint, hash, refHash, expandWithLabel, deriveSecret,
    deriveTreeSecret, signWithLabel, verifyWithLabel, encryptWithLabel, decryptWithLabel,
    deriveKeyPair, x25519PublicKey, tree, encodeGroupContext, keySchedule, exportSecret,
    messageKey, senderDataKey,
  },
};
});
