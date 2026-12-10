// SPDX-License-Identifier: Apache-2.0
// Normalized W3C Web Cryptography API surface for VuroWebABI v1.
// VuroWebABI v1 elevates the full WebCrypto surface to [SecureContext].
typedef (object or DOMString) AlgorithmIdentifier;
typedef AlgorithmIdentifier HashAlgorithmIdentifier;
typedef (ArrayBuffer or Uint8Array or DataView) BufferSource;
enum KeyType { "public", "private", "secret" };
enum KeyUsage { "encrypt", "decrypt", "sign", "verify", "deriveKey", "deriveBits", "wrapKey", "unwrapKey" };
enum KeyFormat { "raw", "pkcs8", "spki", "jwk" };
dictionary Algorithm { required DOMString name; };
dictionary AesKeyGenParams : Algorithm { required [EnforceRange] unsigned short length; };
dictionary EcKeyGenParams : Algorithm { required DOMString namedCurve; };
dictionary AesGcmParams : Algorithm { required BufferSource iv; BufferSource additionalData; [EnforceRange] octet tagLength = 128; };
dictionary HkdfParams : Algorithm { required HashAlgorithmIdentifier hash; required BufferSource salt; required BufferSource info; };
dictionary JsonWebKey {
  DOMString kty = "";
  DOMString alg = "";
  boolean ext = false;
  sequence<DOMString> key_ops = [];
  DOMString crv = "";
  DOMString x = "";
  DOMString y = "";
  DOMString d = "";
  DOMString k = "";
};
dictionary CryptoKeyPair { required CryptoKey publicKey; required CryptoKey privateKey; };
[Exposed=(Window,Worker), SecureContext]
interface CryptoKey {
  readonly attribute KeyType type;
  readonly attribute boolean extractable;
  readonly attribute object algorithm;
  readonly attribute FrozenArray<KeyUsage> usages;
};
[Exposed=(Window,Worker), SecureContext]
interface SubtleCrypto {
  Promise<ArrayBuffer> encrypt(AlgorithmIdentifier algorithm, CryptoKey key, BufferSource data);
  Promise<ArrayBuffer> decrypt(AlgorithmIdentifier algorithm, CryptoKey key, BufferSource data);
  Promise<ArrayBuffer> sign(AlgorithmIdentifier algorithm, CryptoKey key, BufferSource data);
  Promise<boolean> verify(AlgorithmIdentifier algorithm, CryptoKey key, BufferSource signature, BufferSource data);
  Promise<ArrayBuffer> digest(HashAlgorithmIdentifier algorithm, BufferSource data);
  Promise<(CryptoKey or CryptoKeyPair)> generateKey(AlgorithmIdentifier algorithm, boolean extractable, sequence<KeyUsage> keyUsages);
  Promise<CryptoKey> deriveKey(AlgorithmIdentifier algorithm, CryptoKey baseKey, AlgorithmIdentifier derivedKeyType, boolean extractable, sequence<KeyUsage> keyUsages);
  Promise<ArrayBuffer> deriveBits(AlgorithmIdentifier algorithm, CryptoKey baseKey, unsigned long length);
  Promise<CryptoKey> importKey(KeyFormat format, (BufferSource or JsonWebKey) keyData, AlgorithmIdentifier algorithm, boolean extractable, sequence<KeyUsage> keyUsages);
  Promise<(ArrayBuffer or JsonWebKey)> exportKey(KeyFormat format, CryptoKey key);
};
[Exposed=(Window,Worker), SecureContext]
interface Crypto {
  [SameObject] readonly attribute SubtleCrypto subtle;
  Uint8Array getRandomValues(Uint8Array array);
  DOMString randomUUID();
};
partial interface Window {
  [SecureContext, SameObject] readonly attribute Crypto crypto;
};
