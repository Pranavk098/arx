// AES-256-GCM envelope encryption. A fresh data key encrypts each payload; the data key is
// wrapped by the KMS key-encryption key (KEK). The encryption context is bound as AAD.
import { createCipheriv, createDecipheriv, randomBytes, createHash } from 'node:crypto';

const KEK = process.env.KMS_KEK_HEX
  ? Buffer.from(process.env.KMS_KEK_HEX, 'hex')
  : randomBytes(32); // dev/test: ephemeral per-process KEK
const KEK_ID = 'kms://local/clinical-notes/' + createHash('sha256').update(KEK).digest('hex').slice(0, 12);

const b64 = (buf) => buf.toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');
const aadFor = (context) => Buffer.from(JSON.stringify(context ?? {}));

function seal(key, plaintext, aad) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: b64(iv), tag: b64(cipher.getAuthTag()), ct: b64(ct) };
}

function open(key, { iv, tag, ct }, aad) {
  const decipher = createDecipheriv('aes-256-gcm', key, unb64(iv));
  decipher.setAAD(aad);
  decipher.setAuthTag(unb64(tag));
  return Buffer.concat([decipher.update(unb64(ct)), decipher.final()]);
}

export function encryptEnvelope(plaintext, context = {}) {
  const dataKey = randomBytes(32);
  const aad = aadFor(context);
  const payload = seal(dataKey, Buffer.from(String(plaintext), 'utf8'), aad);
  const wrappedKey = seal(KEK, dataKey, Buffer.from(KEK_ID));
  return { v: 1, alg: 'AES-256-GCM', kekId: KEK_ID, wrappedKey, context, ...payload };
}

export function decryptEnvelope(blob, context = blob?.context) {
  if (!isEnvelope(blob)) throw new TypeError('not a KMS envelope');
  const dataKey = open(KEK, blob.wrappedKey, Buffer.from(blob.kekId));
  return open(dataKey, blob, aadFor(context)).toString('utf8');
}

export function isEnvelope(blob) {
  return Boolean(blob && blob.v === 1 && blob.alg === 'AES-256-GCM' && blob.wrappedKey && blob.ct && blob.tag);
}

export const kmsEnvelope = { encryptEnvelope, decryptEnvelope, isEnvelope };
