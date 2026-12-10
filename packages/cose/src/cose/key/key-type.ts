export enum KeyType {
  Okp = 1,
  Ec = 2,
  Oct = 4,
  /** RFC 9964 § 8.1.2.1: Algorithm Key Pair, the key type of ML-DSA keys. */
  Akp = 7,
  Reserved = 0,
}
