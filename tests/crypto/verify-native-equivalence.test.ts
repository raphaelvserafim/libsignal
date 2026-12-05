import { describe, it, expect } from 'vitest'
import * as curveJs from 'curve25519-js'
import { randomBytes } from 'crypto'
import { generateKeyPair, calculateSignature, verifySignature } from '../../src/crypto/curve'

// verifySignature passou a usar Ed25519 nativo (OpenSSL). Este teste prende o
// resultado ao do curve25519-js — a implementação antiga — em aceitação E rejeição.
// Ver wame-curve-verify-sempre-true: verificação que só testa o "true" é decorativa.

const jsVerify = (pub: Buffer, msg: Buffer, sig: Buffer) => curveJs.verify(pub.subarray(1), msg, sig)

describe('verifySignature nativo ≡ curve25519-js', () => {
  it('concorda em 200 rodadas aleatórias (válida, msg/assinatura/chave adulteradas, bit de sinal)', () => {
    let accepted = 0
    let rejected = 0
    for (let i = 0; i < 200; i++) {
      const kp = generateKeyPair()
      const other = generateKeyPair()
      const msg = randomBytes(1 + (i % 80))
      const sig = calculateSignature(kp.privKey, msg)

      const badMsg = Buffer.from(msg)
      badMsg[i % badMsg.length] ^= 1 << i % 8
      const badSig = Buffer.from(sig)
      badSig[i % 63] ^= 1 << i % 8
      const flippedSign = Buffer.from(sig)
      flippedSign[63] ^= 0x80

      const cases: [Buffer, Buffer, Buffer][] = [
        [kp.pubKey, msg, sig],
        [kp.pubKey, badMsg, sig],
        [kp.pubKey, msg, badSig],
        [kp.pubKey, msg, flippedSign],
        [other.pubKey, msg, sig],
      ]
      for (const [pub, m, s] of cases) {
        const expected = jsVerify(pub, m, s)
        expect(verifySignature(pub, m, s)).toBe(expected)
        expected ? accepted++ : rejected++
      }
    }
    expect(accepted).toBe(200)
    expect(rejected).toBe(800)
  }, 30_000)

  it('assinatura do curve25519-js (bit de sinal aleatório) é aceita', () => {
    for (let i = 0; i < 100; i++) {
      const kp = curveJs.generateKeyPair(randomBytes(32))
      const msg = randomBytes(33)
      const sig = Buffer.from(curveJs.sign(kp.private, msg, randomBytes(64)))
      const pub = Buffer.concat([Buffer.from([5]), Buffer.from(kp.public)])
      expect(verifySignature(pub, msg, sig)).toBe(true)
    }
  }, 30_000)
})
