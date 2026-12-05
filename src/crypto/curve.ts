import * as curveJs from 'curve25519-js'
import { generateKeyPairSync, randomBytes } from 'crypto'
import * as nodeCrypto from 'crypto'

// from: https://github.com/digitalbazaar/x25519-key-agreement-key-2019/blob/master/lib/crypto.js
const PUBLIC_KEY_DER_PREFIX = Buffer.from([48, 42, 48, 5, 6, 3, 43, 101, 110, 3, 33, 0])

const PRIVATE_KEY_DER_PREFIX = Buffer.from([48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 110, 4, 34, 4, 32])

const KEY_BUNDLE_TYPE = Buffer.from([5])

const prefixKeyInPublicKey = (pubKey: Uint8Array): Buffer => {
  if (pubKey.length === 0) {
    throw new Error('Public key cannot be empty')
  }

  return Buffer.concat([KEY_BUNDLE_TYPE, pubKey])
}

function validatePrivKey(privKey: Uint8Array): void {
  if (privKey === undefined || privKey === null) {
    throw new Error('Private key cannot be undefined or null')
  }
  if (!(privKey instanceof Uint8Array)) {
    throw new Error(
      `Invalid private key type: ${privKey && typeof privKey === 'object' ? (privKey as any).constructor?.name : typeof privKey}`,
    )
  }
  if (privKey.byteLength !== 32) {
    throw new Error(`Incorrect private key length: ${privKey.byteLength}`)
  }
}

function scrubPubKeyFormat(pubKey: Uint8Array): Buffer {
  if (!(pubKey instanceof Uint8Array)) {
    throw new Error(
      `Invalid public key type: ${pubKey && typeof pubKey === 'object' ? (pubKey as any).constructor?.name : typeof pubKey}`,
    )
  }

  if (!pubKey || ((pubKey.byteLength !== 33 || pubKey[0] !== 5) && pubKey.byteLength !== 32)) {
    throw new Error('Invalid public key')
  }

  if (pubKey.byteLength === 33) {
    return Buffer.from(pubKey.slice(1))
  } else {
    console.error('WARNING: Expected pubkey of length 33, please report the ST and client that generated the pubkey')
    return Buffer.from(pubKey)
  }
}

function unclampEd25519PrivateKey(clampedSk: Uint8Array): Uint8Array {
  if (!clampedSk || clampedSk.length !== 32) {
    throw new Error('Invalid private key for unclamping')
  }

  const unclampedSk = new Uint8Array(clampedSk)

  unclampedSk[0] |= 6 // Set last 3 bits to `110` pattern
  unclampedSk[31] |= 128 // Set highest bit
  unclampedSk[31] &= ~64 // Clear second-highest bit

  return unclampedSk
}

export function getPublicFromPrivateKey(privKey: Uint8Array): Buffer {
  const unclampedPK = unclampEd25519PrivateKey(privKey)
  const keyPair = curveJs.generateKeyPair(unclampedPK)
  return prefixKeyInPublicKey(keyPair.public)
}

export function generateKeyPair(): { pubKey: Buffer; privKey: Buffer } {
  try {
    // Try to use Node.js native crypto if x25519 is supported
    const { publicKey: publicDerBytes, privateKey: privateDerBytes } = generateKeyPairSync(
      'x25519' as any,
      {
        publicKeyEncoding: { format: 'der', type: 'spki' },
        privateKeyEncoding: { format: 'der', type: 'pkcs8' },
      } as any,
    )
    const pubKey = Buffer.from(publicDerBytes.slice(PUBLIC_KEY_DER_PREFIX.length, PUBLIC_KEY_DER_PREFIX.length + 32))

    const privKey = Buffer.from(
      privateDerBytes.slice(PRIVATE_KEY_DER_PREFIX.length, PRIVATE_KEY_DER_PREFIX.length + 32),
    )

    return {
      pubKey: prefixKeyInPublicKey(pubKey),
      privKey,
    }
  } catch (e) {
    const keyPair = curveJs.generateKeyPair(randomBytes(32))
    return {
      privKey: Buffer.from(keyPair.private),
      pubKey: prefixKeyInPublicKey(Buffer.from(keyPair.public)),
    }
  }
}

export function calculateAgreement(pubKey: Uint8Array, privKey: Uint8Array): Buffer {
  const scrubbed = scrubPubKeyFormat(pubKey)
  validatePrivKey(privKey)

  if (scrubbed.byteLength !== 32) {
    throw new Error('Invalid public key')
  }

  if (typeof nodeCrypto.diffieHellman === 'function') {
    const nodePrivateKey = nodeCrypto.createPrivateKey({
      key: Buffer.concat([PRIVATE_KEY_DER_PREFIX, privKey]),
      format: 'der',
      type: 'pkcs8',
    })
    const nodePublicKey = nodeCrypto.createPublicKey({
      key: Buffer.concat([PUBLIC_KEY_DER_PREFIX, scrubbed]),
      format: 'der',
      type: 'spki',
    })

    return nodeCrypto.diffieHellman({
      privateKey: nodePrivateKey,
      publicKey: nodePublicKey,
    })
  } else {
    const secret = curveJs.sharedKey(privKey, scrubbed)
    return Buffer.from(secret)
  }
}

export function calculateSignature(privKey: Uint8Array, message: Uint8Array): Buffer {
  validatePrivKey(privKey)
  if (!message || message.byteLength === 0) {
    throw new Error('Invalid message')
  }
  return Buffer.from(curveJs.sign(privKey, message, randomBytes(64)))
}

export function verifySignature(pubKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  const scrubbed = scrubPubKeyFormat(pubKey)

  if (scrubbed.byteLength !== 32) {
    throw new Error('Invalid public key')
  }
  if (!msg || msg.byteLength === 0) {
    throw new Error('Invalid message')
  }
  if (!sig || sig.byteLength !== 64) {
    throw new Error('Invalid signature')
  }

  try {
    return nodeCrypto.verify(null, msg, ed25519KeyFromMontgomery(scrubbed, sig[63] & 0x80), stripSignBit(sig))
  } catch {
    // Runtime sem Ed25519 no OpenSSL, ou chave que não decodifica como ponto: o
    // caminho em JS decide (e devolve false para ponto inválido, como antes).
    return curveJs.verify(scrubbed, msg, sig)
  }
}

// --- XEdDSA verify nativo -------------------------------------------------------
//
// O curve25519-js verifica em JS puro: ~2 ms por chamada, bloqueando o event loop,
// e isto roda a cada mensagem de grupo recebida (SenderKeyMessage) e a cada prekey
// assinada. O acordo de chave já era nativo (~0,04 ms). Aqui fazemos a mesma conta
// do curve25519-js (curve25519_sign_open) e entregamos o Ed25519 ao OpenSSL:
//   1. y_edwards = (u - 1) / (u + 1) mod p   (convertPublicKey)
//   2. o bit de sinal de x vem do bit alto do último byte da assinatura
//   3. esse bit é limpo da assinatura antes do Ed25519 padrão
// Única diferença: o OpenSSL rejeita S >= L (assinatura maleável), que o TweetNaCl
// aceitava. Assinatura legítima sempre tem S reduzido, então só o forjado muda.

const P25519 = (1n << 255n) - 19n
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const MAX_CACHED_KEYS = 1024
const edKeyCache = new Map<string, nodeCrypto.KeyObject>()

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n
  base %= P25519
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % P25519
    base = (base * base) % P25519
    exp >>= 1n
  }
  return result
}

function ed25519KeyFromMontgomery(montgomery: Buffer, signBit: number): nodeCrypto.KeyObject {
  const cacheKey = montgomery.toString('hex') + (signBit ? '1' : '0')
  const cached = edKeyCache.get(cacheKey)
  if (cached) return cached

  // unpack25519 ignora o bit 255; o resto da aritmética é mod p.
  let u = 0n
  for (let i = 31; i >= 0; i--) u = (u << 8n) | BigInt(montgomery[i])
  u &= (1n << 255n) - 1n

  // Inverso por Fermat; u + 1 ≡ 0 dá inverso 0, igual ao inv25519 do TweetNaCl.
  const y = (((u - 1n + P25519) % P25519) * modPow(u + 1n, P25519 - 2n)) % P25519

  const ed = Buffer.alloc(32)
  let rest = y
  for (let i = 0; i < 32; i++) {
    ed[i] = Number(rest & 0xffn)
    rest >>= 8n
  }
  ed[31] |= signBit

  const key = nodeCrypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, ed]), format: 'der', type: 'spki' })
  if (edKeyCache.size >= MAX_CACHED_KEYS) edKeyCache.delete(edKeyCache.keys().next().value as string)
  edKeyCache.set(cacheKey, key)
  return key
}

function stripSignBit(sig: Uint8Array): Buffer {
  const out = Buffer.from(sig)
  out[63] &= 0x7f
  return out
}

const curve = {
  getPublicFromPrivateKey,
  generateKeyPair,
  calculateAgreement,
  calculateSignature,
  verifySignature,
}

export default curve
