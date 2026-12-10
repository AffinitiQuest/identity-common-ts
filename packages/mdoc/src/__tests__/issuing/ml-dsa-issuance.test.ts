import 'reflect-metadata'
import { randomBytes } from '@noble/hashes/utils.js'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { concatBytes, hexDecode } from '@owf/identity-common'
import { createCertificate, parseCertificate, type TbsSigner } from '@owf/x509'
import { expect, suite, test } from 'vitest'
import { CoseKey, DeviceKey, Issuer, IssuerSigned, KeyType, type MdocContext, SignatureAlgorithm } from '../..'
import { DEVICE_JWK_PUBLIC } from '../config'
import { mdocContext } from '../context'

const mlDsa = {
  [SignatureAlgorithm['ML-DSA-44']]: ml_dsa44,
  [SignatureAlgorithm['ML-DSA-65']]: ml_dsa65,
  [SignatureAlgorithm['ML-DSA-87']]: ml_dsa87,
} as Record<number, typeof ml_dsa44>

// RFC 9881: the SubjectPublicKeyInfo of an ML-DSA key is this DER prefix, with the algorithm OID, and then the public key.
const spkiPrefixes: Record<number, Uint8Array> = {
  [SignatureAlgorithm['ML-DSA-44']]: hexDecode('30820532300b06096086480165030403110382052100'),
  [SignatureAlgorithm['ML-DSA-65']]: hexDecode('308207b2300b0609608648016503040312038207a100'),
  [SignatureAlgorithm['ML-DSA-87']]: hexDecode('30820a32300b060960864801650304031303820a2100'),
}

// Pure ML-DSA with an empty context (RFC 9964 § 5). The key is expanded from its seed (RFC 9964 § 4).
const mlDsaContext: MdocContext = {
  ...mdocContext,
  cose: {
    sign1: {
      sign: async ({ key, toBeSigned }) =>
        mlDsa[key.algorithm as number].sign(toBeSigned, mlDsa[key.algorithm as number].keygen(key.priv).secretKey),
      verify: async ({ key, toBeVerified, signature }) =>
        mlDsa[key.algorithm as number].verify(signature, toBeVerified, key.publicKey),
    },
  },
  x509: {
    ...mdocContext.x509,
    getPublicKey: async ({ certificate, algorithm }) => {
      const { spki } = parseCertificate(certificate).publicKey
      const prefix = spkiPrefixes[algorithm as number]
      if (!prefix || spki.length <= prefix.length || !prefix.every((byte, i) => spki[i] === byte)) {
        throw new Error(`The certificate has no key for algorithm ${algorithm}`)
      }
      return CoseKey.create({ keyType: KeyType.Akp, algorithm, pub: spki.slice(prefix.length) })
    },
  },
}

const notBefore = new Date('2026-01-01T00:00:00Z')
const notAfter = new Date('2030-01-01T00:00:00Z')
const signed = new Date('2027-01-01T00:00:00Z')
const validUntil = new Date('2028-01-01T00:00:00Z')

/**
 * Creates an IACA with an EC P-256 key, and a document signer certificate it issues for a new ML-DSA key.
 * An ML-DSA document signer under an EC IACA is enough here: the mdoc is signed by the document signer, and
 * the signatures of the certificates are checked by the context, not by this library.
 */
async function createMlDsaIssuer(algorithm: SignatureAlgorithm) {
  const iacaKeys = (await globalThis.crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair
  const signer: TbsSigner = async (tbs) =>
    new Uint8Array(
      await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, iacaKeys.privateKey, new Uint8Array(tbs))
    )

  const iaca = await createCertificate({
    subject: [
      ['countryName', 'NL'],
      ['commonName', 'Test IACA'],
    ],
    subjectPublicKey: await globalThis.crypto.subtle.exportKey('jwk', iacaKeys.publicKey),
    serialNumber: '01',
    notBefore,
    notAfter,
    signatureAlgorithm: 'ES256',
    basicConstraints: { cA: true, pathLenConstraint: 0 },
    signer,
  })

  const seed = randomBytes(32)
  const { publicKey } = mlDsa[algorithm].keygen(seed)
  const documentSigner = await createCertificate({
    subject: [
      ['countryName', 'NL'],
      ['commonName', `Test ${SignatureAlgorithm[algorithm]} Document Signer`],
    ],
    subjectPublicKey: concatBytes(spkiPrefixes[algorithm], publicKey),
    issuerCertificate: iaca.der,
    serialNumber: '02',
    notBefore,
    notAfter,
    signatureAlgorithm: 'ES256',
    keyUsage: ['digitalSignature'],
    // ISO/IEC 18013-5 Annex B: the extended key usage of a document signer
    extendedKeyUsage: ['1.0.18013.5.1.2'],
    signer,
  })

  return {
    iaca: iaca.der,
    documentSigner: documentSigner.der,
    signingKey: CoseKey.create({ keyType: KeyType.Akp, algorithm, pub: publicKey, priv: seed }),
  }
}

suite('Issuance with ML-DSA', () => {
  // The signature sizes of RFC 9964 Table 1
  test.each([
    { alg: 'ML-DSA-44', digestAlgorithm: 'SHA-384', signatureLength: 2420 },
    { alg: 'ML-DSA-65', digestAlgorithm: 'SHA-384', signatureLength: 3309 },
    { alg: 'ML-DSA-87', digestAlgorithm: 'SHA-512', signatureLength: 4627 },
  ] as const)(
    'issues and verifies an mdoc signed with $alg (RFC 9964)',
    async ({ alg, digestAlgorithm, signatureLength }) => {
      const algorithm = SignatureAlgorithm[alg]
      const { iaca, documentSigner, signingKey } = await createMlDsaIssuer(algorithm)

      const issuer = new Issuer('org.iso.18013.5.1.mDL', mlDsaContext)
      issuer.addIssuerNamespace('org.iso.18013.5.1', { family_name: 'Doe', given_name: 'Jane' })
      const issued = await issuer.sign({
        signingKey,
        certificates: [documentSigner],
        algorithm,
        digestAlgorithm,
        deviceKeyInfo: { deviceKey: DeviceKey.fromJwk(DEVICE_JWK_PUBLIC) },
        validityInfo: { signed, validFrom: signed, validUntil },
      })

      const issuerSigned = IssuerSigned.fromEncodedForOid4Vci(issued.encodedForOid4Vci)
      expect(issuerSigned.issuerAuth.algorithm).toBe(algorithm)
      expect(issuerSigned.issuerAuth.signature).toHaveLength(signatureLength)

      const options = {
        now: new Date('2027-02-01T00:00:00Z'),
        trustedCertificates: [{ issuance: [iaca] }],
        status: { disableValidation: true },
      }
      await expect(issuerSigned.issuerAuth.verify(options, mlDsaContext)).resolves.toBeDefined()
      await expect(issuerSigned.verify(options, mlDsaContext)).resolves.toBeDefined()

      issuerSigned.issuerAuth.signature[0] ^= 0x01
      await expect(issuerSigned.issuerAuth.verify(options, mlDsaContext)).rejects.toThrow()
    }
  )
})
