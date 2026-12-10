import { bytesToString, concatBytes, stringToBytes } from '@owf/identity-common'
import { z } from 'zod'
import { CborStructure } from '../../cbor'
import { TypedMap, typedMap } from '../../utils/typed-map'
import { zUint8Array } from '../../utils/zod'
import {
  CoseInvalidKtyForRawError,
  CoseInvalidValueForKtyError,
  CosePubNotDefinedError,
  CoseXNotDefinedError,
  CoseYNotDefinedError,
} from '../error'
import type { MacAlgorithm, SignatureAlgorithm } from '../headers'
import { Curve } from './curve'
import { coseKeyToJwkClaim, coseOptionsJwkMap, jwkCoseOptionsMap, jwkToCoseKey } from './jwk'
import { KeyOps } from './key-operation'
import { KeyType } from './key-type'

export enum CoseKeyParameter {
  KeyType = 1,
  KeyId = 2,
  Algorithm = 3,
  KeyOps = 4,
  BaseIv = 5,

  // EC Key or Oct with K, or the `pub` of an AKP key (RFC 9964 § 8.1.3)
  CurveOrK = -1,
  // EC or OKP x, or the `priv` of an AKP key (RFC 9964 § 8.1.3). For ML-DSA, `priv` is the 32 byte
  // seed, not the expanded private key (RFC 9964 § 4)
  X = -2,
  Y = -3,
  D = -4,
}

// Zod schema for CoseKey validation
const zCoseKey = typedMap(
  [
    [CoseKeyParameter.KeyType, z.union([z.enum(KeyType), z.string()])],
    [
      CoseKeyParameter.KeyId,
      // NOTE: string is NOT allowed, but seems mDocs issued with v0.5 of this library
      // do include string keyIds. We need to ensure we don't break interop. For newly
      // created keys we ensure correct encoding.
      zUint8Array.or(z.string()).exactOptional(),
    ],
    [
      CoseKeyParameter.Algorithm,
      z
        .union([
          z.string({ error: 'Cose algorithm must be a string' }),
          z.number({ error: 'Cose algorithm must be a number' }),
        ])
        .exactOptional(),
    ],
    [CoseKeyParameter.KeyOps, z.array(z.union([z.enum(KeyOps), z.string()])).exactOptional()],
    [CoseKeyParameter.BaseIv, zUint8Array.exactOptional()],
    [CoseKeyParameter.CurveOrK, z.union([z.enum(Curve), zUint8Array]).exactOptional()],
    [CoseKeyParameter.X, zUint8Array.exactOptional()],
    [CoseKeyParameter.Y, zUint8Array.exactOptional()],
    [CoseKeyParameter.D, zUint8Array.exactOptional()],
  ] as const,
  { keyLabels: CoseKeyParameter }
)

// Infer structure type from Zod schema
export type CoseKeyDecodedStructure = z.output<typeof zCoseKey>
export type CoseKeyEncodedStructure = z.input<typeof zCoseKey>

// Manual options type (user-facing API)
export type CoseKeyOptions = {
  keyType: KeyType | string
  keyId?: string
  algorithm?: string | number
  keyOps?: Array<KeyOps | string>
  baseIv?: Uint8Array

  curve?: Curve
  x?: Uint8Array
  y?: Uint8Array

  d?: Uint8Array

  k?: Uint8Array

  /** The public key of an AKP key (RFC 9964 § 8.1.3), e.g. an encoded ML-DSA public key. */
  pub?: Uint8Array
  /**
   * The private key of an AKP key (RFC 9964 § 8.1.3).
   *
   * For ML-DSA this is the 32 byte seed ξ that ML-DSA.KeyGen of FIPS 204 expands into the key pair,
   * not the expanded private key (sk) of FIPS 204: RFC 9964 § 4 requires the seed, and defines no
   * means of using the expanded form. Pass the seed, e.g. the `priv` of an ML-DSA JWK.
   */
  priv?: Uint8Array
}

export class CoseKey extends CborStructure<CoseKeyEncodedStructure, CoseKeyDecodedStructure> {
  public static override get encodingSchema() {
    return zCoseKey
  }

  public get keyType() {
    return this.structure.get(CoseKeyParameter.KeyType)
  }

  public get keyId() {
    const keyId = this.structure.get(CoseKeyParameter.KeyId)
    return keyId instanceof Uint8Array ? bytesToString(keyId) : keyId
  }

  public get algorithm() {
    return this.structure.get(CoseKeyParameter.Algorithm) as SignatureAlgorithm | MacAlgorithm | undefined
  }

  public get keyOps() {
    return this.structure.get(CoseKeyParameter.KeyOps)
  }

  public get baseIv() {
    return this.structure.get(CoseKeyParameter.BaseIv)
  }

  public get curve() {
    if (this.keyType === KeyType.Ec || this.keyType === KeyType.Okp) {
      // Casting is needed, as it can be both Curve or K
      return this.structure.get(CoseKeyParameter.CurveOrK) as Curve | undefined
    }

    return undefined
  }

  public get x() {
    // Label -2 of an AKP key is its `priv` (for ML-DSA the seed), not a coordinate: returning it here
    // would put the private key in the `x` of the JWK
    if (this.keyType === KeyType.Akp) return undefined
    return this.structure.get(CoseKeyParameter.X)
  }

  public get y() {
    return this.structure.get(CoseKeyParameter.Y)
  }

  public get d() {
    return this.structure.get(CoseKeyParameter.D)
  }

  public get k() {
    if (this.keyType === KeyType.Oct) {
      return this.structure.get(CoseKeyParameter.CurveOrK) as Uint8Array | undefined
    }
    return undefined
  }

  public get pub() {
    if (this.keyType === KeyType.Akp) {
      return this.structure.get(CoseKeyParameter.CurveOrK) as Uint8Array | undefined
    }
    return undefined
  }

  /**
   * The `priv` of an AKP key (RFC 9964 § 8.1.3), `undefined` for other key types and for a public key.
   *
   * For ML-DSA this is the 32 byte seed (RFC 9964 § 4), not the expanded private key of FIPS 204: a
   * `Sign1Context` must derive the key pair from it, e.g. by importing it as the `priv` of an ML-DSA JWK.
   */
  public get priv() {
    if (this.keyType === KeyType.Akp) {
      return this.structure.get(CoseKeyParameter.X)
    }
    return undefined
  }

  public static create(options: CoseKeyOptions) {
    const map: CoseKeyDecodedStructure = new TypedMap([[CoseKeyParameter.KeyType, options.keyType]])

    if (options.keyId !== undefined) {
      map.set(CoseKeyParameter.KeyId, stringToBytes(options.keyId))
    }

    if (options.algorithm !== undefined) {
      map.set(CoseKeyParameter.Algorithm, options.algorithm)
    }

    if (options.keyOps !== undefined) {
      map.set(CoseKeyParameter.KeyOps, options.keyOps)
    }

    if (options.baseIv !== undefined) {
      map.set(CoseKeyParameter.BaseIv, options.baseIv)
    }

    if (options.curve !== undefined) {
      map.set(CoseKeyParameter.CurveOrK, options.curve)
    }

    if (options.x !== undefined) {
      map.set(CoseKeyParameter.X, options.x)
    }

    if (options.y !== undefined) {
      map.set(CoseKeyParameter.Y, options.y)
    }

    if (options.d !== undefined) {
      map.set(CoseKeyParameter.D, options.d)
    }

    if (options.k !== undefined) {
      map.set(CoseKeyParameter.CurveOrK, options.k)
    }

    if (options.pub !== undefined) {
      map.set(CoseKeyParameter.CurveOrK, options.pub)
    }

    // For ML-DSA the seed, not the expanded private key (RFC 9964 § 4)
    if (options.priv !== undefined) {
      map.set(CoseKeyParameter.X, options.priv)
    }

    // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
    return this.fromDecodedStructure(map)
  }

  // TODO: add jwk zod schema
  public static fromJwk(jwk: Record<string, unknown>) {
    if (!('kty' in jwk)) {
      throw new CoseInvalidValueForKtyError('JWK does not contain required kty value')
    }

    const options = Object.entries(jwk).reduce((prev, [key, value]) => {
      const mappedKey = jwkCoseOptionsMap[key] ?? key

      const mapFunction = jwkToCoseKey[key as keyof typeof jwkToCoseKey]
      const convertedValue = mapFunction ? mapFunction(value, jwk) : value

      // Only include if value is not undefined
      if (convertedValue !== undefined) {
        // biome-ignore lint/performance/noAccumulatingSpread: time-complexity is not relevant here
        return { ...prev, [mappedKey]: convertedValue }
      }

      return prev
    }, {} as CoseKeyOptions)

    // biome-ignore lint/complexity/noThisInStatic: this.create is intentional for subclass support
    return this.create(options)
  }

  public get publicKey() {
    if (this.keyType === KeyType.Akp) {
      if (!this.pub) {
        throw new CosePubNotDefinedError()
      }
      return this.pub
    }

    if (this.keyType !== KeyType.Ec && this.keyType !== KeyType.Okp) {
      throw new CoseInvalidKtyForRawError()
    }

    if (!this.x) {
      throw new CoseXNotDefinedError()
    }

    if (this.keyType === KeyType.Okp) {
      return this.x
    }

    if (!this.y) {
      throw new CoseYNotDefinedError()
    }

    return concatBytes(Uint8Array.from([0x04]), this.x, this.y)
  }

  public get jwk(): Record<string, unknown> {
    // Convert CoseKey properties to JWK format
    const options: CoseKeyOptions = {
      keyType: this.keyType,
      keyId: this.keyId,
      algorithm: this.algorithm,
      keyOps: this.keyOps,
      baseIv: this.baseIv,
      curve: this.curve,
      x: this.x,
      y: this.y,
      d: this.d,
      k: this.k,
      pub: this.pub,
      priv: this.priv,
    }

    return Object.entries(options).reduce(
      (prev, [key, value]) => ({
        // biome-ignore lint/performance/noAccumulatingSpread: time-complexity is not relevant here
        ...prev,
        [coseOptionsJwkMap[key] ?? key]:
          typeof coseKeyToJwkClaim[key as keyof typeof coseKeyToJwkClaim] === 'function'
            ? // @ts-ignore
              coseKeyToJwkClaim[key as keyof typeof coseKeyToJwkClaim](value)
            : undefined,
      }),
      {}
    )
  }
}
