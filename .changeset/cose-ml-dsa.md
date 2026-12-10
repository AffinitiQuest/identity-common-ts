---
'@owf/cose': patch
---

Support ML-DSA (RFC 9964). `SignatureAlgorithm` has `'ML-DSA-44'` (-48), `'ML-DSA-65'` (-49) and `'ML-DSA-87'` (-50), named as in the IANA COSE Algorithms registry, and `KeyType` has `Akp` (7). A `CoseKey` of key type AKP has `pub` (label -1) and `priv` (label -2: for ML-DSA the 32 byte seed, not the expanded private key, RFC 9964 § 4), converts to and from the JWK of RFC 9964 § 3 (`kty` `AKP`, `alg` `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`), and gives its `pub` as `publicKey`. `Sign1` signs and verifies with an ML-DSA algorithm only with an AKP key of that same `alg`, and refuses an AKP key for any other algorithm. As with the other algorithms, the signing and verifying is done by the `Sign1Context` you pass in. The `x` of an AKP key is `undefined`, so its JWK carries `priv` and not an `x`.
