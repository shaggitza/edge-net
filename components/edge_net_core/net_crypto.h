#pragma once

#include "net_types.h"

namespace esphome::edge_net {
// Primitives, implemented once on libsodium (net_crypto_sodium.h). Every
// operation fails closed. Mesh members (net_member.h) use only the symmetric
// half, so their firmware never links the Ed25519 code.
class SymmetricCrypto {
 public:
  virtual ~SymmetricCrypto() = default;
  // SHA-256 of data || more (HMAC hashes a padded key and a message without a copy).
  virtual Digest sha256(const uint8_t *data, size_t size, const uint8_t *more = nullptr, size_t more_size = 0) = 0;
  virtual bool random(uint8_t *out, size_t size) = 0;
  // ChaCha20-Poly1305 IETF, 12-byte nonce, 16-byte tag appended to ciphertext.
  virtual bool seal(const SymmetricKey &key, const uint8_t *nonce, const uint8_t *aad, size_t aad_size,
                    const uint8_t *plain, size_t size, uint8_t *out) = 0;
  virtual bool open(const SymmetricKey &key, const uint8_t *nonce, const uint8_t *aad, size_t aad_size,
                    const uint8_t *cipher, size_t size, uint8_t *out) = 0;
  Digest hmac(const uint8_t *key, size_t key_size, const uint8_t *data, size_t size) {
    std::array<uint8_t, 64> block{};
    if (key_size > block.size()) {
      auto folded = sha256(key, key_size);
      std::memcpy(block.data(), folded.data(), folded.size());
    } else if (key_size) {
      std::memcpy(block.data(), key, key_size);
    }
    for (auto &b : block) b ^= 0x36;
    auto first = sha256(block.data(), block.size(), data, size);
    for (auto &b : block) b ^= 0x36 ^ 0x5c;
    return sha256(block.data(), block.size(), first.data(), first.size());
  }
  // RFC 5869 with a single 32-byte output block; `info` is a short fixed label.
  template<size_t N>
  SymmetricKey hkdf(const uint8_t *salt, size_t salt_size, const uint8_t *secret, size_t secret_size,
                    const uint8_t (&info)[N]) {
    auto prk = hmac(salt, salt_size, secret, secret_size);
    uint8_t message[N + 1];
    std::memcpy(message, info, N);
    message[N] = 1;
    auto okm = hmac(prk.data(), prk.size(), message, sizeof(message));
    SymmetricKey out{};
    std::memcpy(out.data(), okm.data(), out.size());
    return out;
  }
};

class Crypto : public SymmetricCrypto {
 public:
  // Ed25519 identity; the same key does Diffie-Hellman on the Edwards curve.
  virtual bool generate(PrivateKey &key) = 0;
  virtual bool public_key(const PrivateKey &key, PublicKey &out) = 0;
  virtual bool sign(const PrivateKey &key, const uint8_t *data, size_t size, Signature &out) = 0;
  virtual bool verify(const PublicKey &key, const uint8_t *data, size_t size, const Signature &signature) = 0;
  // [a]Peer as a compressed point; callers always pass it through HKDF.
  virtual bool ecdh(const PrivateKey &key, const PublicKey &peer, SymmetricKey &out) = 0;
};
}  // namespace esphome::edge_net
