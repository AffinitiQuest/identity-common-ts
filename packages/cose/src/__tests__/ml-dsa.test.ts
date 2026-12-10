import { randomBytes } from '@noble/hashes/utils.js'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { base64url, hexDecode, stringToBytes } from '@owf/identity-common'
import { describe, expect, test, vi } from 'vitest'
import {
  CoseInvalidAlgorithmError,
  CoseKey,
  CosePubNotDefinedError,
  Curve,
  KeyType,
  RegisteredCwtHeaderClaimKey,
  Sign1,
  type Sign1Context,
  SignatureAlgorithm,
} from '../cose'
import { mlDsa44Vector, mlDsa65Vector, mlDsa87Vector, mlDsaVectors } from './ml-dsa-vectors'

const algorithms = {
  'ML-DSA-44': SignatureAlgorithm['ML-DSA-44'],
  'ML-DSA-65': SignatureAlgorithm['ML-DSA-65'],
  'ML-DSA-87': SignatureAlgorithm['ML-DSA-87'],
} as const

type MlDsaName = keyof typeof algorithms

const mlDsa = {
  [SignatureAlgorithm['ML-DSA-44']]: ml_dsa44,
  [SignatureAlgorithm['ML-DSA-65']]: ml_dsa65,
  [SignatureAlgorithm['ML-DSA-87']]: ml_dsa87,
} as Record<number, typeof ml_dsa44>

// Pure ML-DSA with an empty context (RFC 9964 § 5). The key is expanded from its seed (RFC 9964 § 4).
const mlDsaContext: Sign1Context = {
  sign: async ({ key, toBeSigned }) =>
    mlDsa[key.algorithm as number].sign(toBeSigned, mlDsa[key.algorithm as number].keygen(key.priv).secretKey),
  verify: async ({ key, toBeVerified, signature }) =>
    mlDsa[key.algorithm as number].verify(signature, toBeVerified, key.publicKey),
}

const createAkpKey = (alg: MlDsaName) => {
  const algorithm = algorithms[alg]
  const seed = randomBytes(32)
  return CoseKey.create({ keyType: KeyType.Akp, algorithm, pub: mlDsa[algorithm].keygen(seed).publicKey, priv: seed })
}

const createSign1 = (algorithm: SignatureAlgorithm, signature?: Uint8Array) =>
  Sign1.create({
    protectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.Algorithm, algorithm]]),
    unprotectedHeaders: new Map(),
    payload: stringToBytes('RFC 9964'),
    signature,
  })

describe('ML-DSA (RFC 9964)', () => {
  test('the algorithms and key type have the values of RFC 9964 § 8.1.1 and § 8.1.2.1', () => {
    expect(SignatureAlgorithm['ML-DSA-44']).toBe(-48)
    expect(SignatureAlgorithm['ML-DSA-65']).toBe(-49)
    expect(SignatureAlgorithm['ML-DSA-87']).toBe(-50)
    expect(KeyType.Akp).toBe(7)
    // The reverse mapping gives the names of the IANA COSE Algorithms registry, as for the other algorithms
    expect(SignatureAlgorithm[-49]).toBe('ML-DSA-65')
  })

  describe.each(mlDsaVectors)('RFC 9964 Appendix A.2 $alg example', (vector) => {
    const algorithm = algorithms[vector.alg as MlDsaName]

    test('decodes the COSE_Key: pub is label -1, the priv seed is label -2', () => {
      const key = CoseKey.decode(hexDecode(vector.key))

      expect(key.keyType).toBe(KeyType.Akp)
      expect(key.algorithm).toBe(algorithm)
      expect(key.pub).toEqual(hexDecode(vector.rawPublicKey))
      expect(key.publicKey).toEqual(hexDecode(vector.rawPublicKey))
      expect(key.priv).toEqual(hexDecode(vector.priv))
      // Labels -1 and -2 of an AKP key are not a curve or an x coordinate
      expect(key.curve).toBeUndefined()
      expect(key.x).toBeUndefined()
    })

    test('converts the COSE_Key to the JWK of RFC 9964 § 3 and back', () => {
      const key = CoseKey.decode(hexDecode(vector.key))

      expect(key.jwk).toMatchObject({
        kty: 'AKP',
        alg: vector.alg,
        pub: base64url.encode(hexDecode(vector.rawPublicKey)),
        priv: base64url.encode(hexDecode(vector.priv)),
      })
      expect(key.jwk.x).toBeUndefined()

      const fromJwk = CoseKey.fromJwk(key.jwk)
      expect(fromJwk.keyType).toBe(KeyType.Akp)
      expect(fromJwk.algorithm).toBe(algorithm)
      expect(fromJwk.pub).toEqual(key.pub)
      expect(fromJwk.priv).toEqual(key.priv)
    })

    test('verifies the COSE_Sign1', async () => {
      const key = CoseKey.decode(hexDecode(vector.key))
      const sign1 = Sign1.decode(hexDecode(vector.sign1))

      expect(sign1.algorithm).toBe(algorithm)
      expect(sign1.jwaAlgorithm).toBe(vector.alg)
      expect(sign1.toBeSigned()).toEqual(hexDecode(vector.rawToBeSigned))
      expect(sign1.signature).toEqual(hexDecode(vector.rawSignature))
      expect(await sign1.verifySignature({ key }, mlDsaContext)).toBe(true)
    })

    test('verifies the COSE_Sign1 with only the public key', async () => {
      const key = CoseKey.decode(hexDecode(vector.key))
      const publicKey = CoseKey.create({ keyType: KeyType.Akp, algorithm, pub: key.pub })

      expect(publicKey.jwk.priv).toBeUndefined()
      expect(await Sign1.decode(hexDecode(vector.sign1)).verifySignature({ key: publicKey }, mlDsaContext)).toBe(true)
    })

    test('rejects the COSE_Sign1 with a changed signature', async () => {
      const key = CoseKey.decode(hexDecode(vector.key))
      const sign1 = Sign1.decode(hexDecode(vector.sign1))
      sign1.signature[0] ^= 0x01

      expect(await sign1.verifySignature({ key }, mlDsaContext)).toBe(false)
    })
  })

  test.each(Object.keys(algorithms) as MlDsaName[])('signs and verifies %s', async (alg) => {
    const algorithm = algorithms[alg]
    const key = createAkpKey(alg)

    const signed = await createSign1(algorithm).sign({ signingKey: key, algorithm }, mlDsaContext)
    const decoded = Sign1.decode(signed.encode())

    expect(decoded.algorithm).toBe(algorithm)
    expect(await decoded.verifySignature({ key }, mlDsaContext)).toBe(true)
  })

  test('signs with the algorithm of the AKP key when no algorithm is given', async () => {
    const key = createAkpKey('ML-DSA-65')
    const sign = vi.fn(mlDsaContext.sign)

    await createSign1(SignatureAlgorithm['ML-DSA-65']).sign({ signingKey: key }, { ...mlDsaContext, sign })

    expect(sign).toHaveBeenCalledWith(expect.objectContaining({ algorithm: SignatureAlgorithm['ML-DSA-65'] }))
  })

  // RFC 9964 § 3: the alg of an AKP key is required, so it names the one ML-DSA parameter set the key is for.
  test.each([
    { algorithm: SignatureAlgorithm['ML-DSA-65'], key: () => CoseKey.decode(hexDecode(mlDsa44Vector.key)) },
    { algorithm: SignatureAlgorithm['ML-DSA-44'], key: () => CoseKey.decode(hexDecode(mlDsa65Vector.key)) },
    { algorithm: SignatureAlgorithm['ML-DSA-87'], key: () => CoseKey.decode(hexDecode(mlDsa65Vector.key)) },
    { algorithm: SignatureAlgorithm['ML-DSA-65'], key: () => CoseKey.decode(hexDecode(mlDsa87Vector.key)) },
    {
      algorithm: SignatureAlgorithm['ML-DSA-44'],
      key: () => CoseKey.create({ keyType: KeyType.Akp, pub: hexDecode(mlDsa44Vector.rawPublicKey) }),
    },
    { algorithm: SignatureAlgorithm.ES256, key: () => CoseKey.decode(hexDecode(mlDsa87Vector.key)) },
    { algorithm: SignatureAlgorithm.ES256, key: () => CoseKey.decode(hexDecode(mlDsa44Vector.key)) },
    {
      algorithm: SignatureAlgorithm['ML-DSA-44'],
      key: () =>
        CoseKey.create({ keyType: KeyType.Ec, curve: Curve['P-256'], algorithm: SignatureAlgorithm['ML-DSA-44'] }),
    },
  ])('rejects verifying alg $algorithm with a key of another type or alg', async ({ algorithm, key }) => {
    const verify = vi.fn(mlDsaContext.verify)

    await expect(
      createSign1(algorithm, new Uint8Array([1])).verifySignature({ key: key() }, { verify })
    ).rejects.toThrow(CoseInvalidAlgorithmError)
    expect(verify).not.toHaveBeenCalled()
  })

  test('rejects signing alg ML-DSA-65 with an ML-DSA-44 key', async () => {
    const key = CoseKey.decode(hexDecode(mlDsa44Vector.key))
    const sign = vi.fn(mlDsaContext.sign)

    await expect(
      createSign1(SignatureAlgorithm['ML-DSA-65']).sign(
        { signingKey: key, algorithm: SignatureAlgorithm['ML-DSA-65'] },
        { ...mlDsaContext, sign }
      )
    ).rejects.toThrow(CoseInvalidAlgorithmError)
    expect(sign).not.toHaveBeenCalled()
  })

  test('an AKP key without pub has no public key', () => {
    const key = CoseKey.create({ keyType: KeyType.Akp, algorithm: SignatureAlgorithm['ML-DSA-44'] })

    expect(() => key.publicKey).toThrow(CosePubNotDefinedError)
  })
})
