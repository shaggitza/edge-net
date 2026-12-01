#pragma once

// The one Crypto implementation, on libsodium. ESPHome already links its
// libsodium port on every platform for API encryption, so edge_net adds only
// glue: ChaCha20-Poly1305 and SHA-256 come from the port. The port does not
// build crypto_sign or SHA-512, so firmware Ed25519 is assembled from the
// port's ref10 group arithmetic plus net_sha512.h, following libsodium's own
// sign/verify. Host tests define EDGE_NET_SODIUM_SIGN to use a full system
// libsodium instead; tests/test_net_crypto.py checks both against RFC 8032.
//
// One 32-byte Ed25519 key per node. Key agreement is X25519 on the birationally
// equivalent Montgomery curve: the peer's Edwards key becomes u = (1+y)/(1-y)
// (crypto_sign_ed25519_pk_to_curve25519) and is multiplied by our clamped
// secret scalar with crypto_scalarmult_curve25519, which API encryption already
// links. Its ladder needs under 1 KB of stack; the Edwards scalar multiplication
// used before needed over 4 KB and its own 1.2 KB of code. The scalar is a
// multiple of 8, so a torsion component in a peer key cannot leak anything, and
// peer keys are anchor-certified anyway.
#if __has_include("esphome/core/defines.h")
#include "esphome/core/defines.h"
#endif
#include "net_crypto.h"
#ifdef EDGE_NET_SODIUM_SIGN
#include <sodium.h>
#else
#include "net_sha512.h"
#include <sodium/core.h>
#include <sodium/crypto_aead_chacha20poly1305.h>
#include <sodium/crypto_hash_sha256.h>
#include <sodium/randombytes.h>
#include <sodium/utils.h>
#if defined(USE_EDGE_NET_MEMBER) && __has_include(<sodium/sodium_esphome.h>)
#include <sodium/sodium_esphome.h>
#endif
#endif
#if defined(USE_EDGE_NET_MEMBER) && defined(SODIUM_ESPHOME_NOISE_FAST_PATH)
// A member (ESP8266) seals with the port's Noise ChaCha20-Poly1305 entry
// points, which API encryption already links, instead of a second copy of the
// cipher plus libsodium's initialisation and random-number code. Nonces must
// be 0000 || 64-bit little-endian counter, which the member protocol uses.
#define EDGE_NET_NOISE_AEAD 1
#endif

#ifndef EDGE_NET_SODIUM_SIGN
// libsodium-internal ref10 API (sodium/private/ed25519_ref10.h). Points are only
// passed by pointer; 40 bytes per coordinate in both of its field layouts.
extern "C" {
struct alignas(8) edge_ge25519_p2 { uint8_t opaque[3 * 40]; };
struct alignas(8) edge_ge25519_p3 { uint8_t opaque[4 * 40]; };
void ge25519_scalarmult_base(edge_ge25519_p3 *h, const unsigned char *a);
void ge25519_scalarmult(edge_ge25519_p3 *h, const unsigned char *a, const edge_ge25519_p3 *p);
int ge25519_frombytes(edge_ge25519_p3 *h, const unsigned char *s);
void ge25519_double_scalarmult_vartime(edge_ge25519_p2 *r, const unsigned char *a, const edge_ge25519_p3 *A,
                                       const unsigned char *b);
int ge25519_frombytes_negate_vartime(edge_ge25519_p3 *h, const unsigned char *s);
void ge25519_p3_tobytes(unsigned char *s, const edge_ge25519_p3 *h);
void ge25519_tobytes(unsigned char *s, const edge_ge25519_p2 *h);
int ge25519_is_canonical(const unsigned char *s);
int ge25519_has_small_order(const unsigned char s[32]);
int sc25519_is_canonical(const unsigned char s[32]);
// Field arithmetic, 10 x 26/25-bit limbs on every 32-bit target.
typedef int32_t edge_fe25519[10];
void fe25519_invert(edge_fe25519 out, const edge_fe25519 z);
void fe25519_frombytes(edge_fe25519 h, const unsigned char *s);
void fe25519_tobytes(unsigned char *s, const edge_fe25519 h);
int crypto_scalarmult_curve25519(unsigned char *q, const unsigned char *n, const unsigned char *p);
}
#endif

namespace esphome::edge_net {
#ifndef EDGE_NET_SODIUM_SIGN
bool random_bytes_for_net(uint8_t *out, size_t size);  // edge_net.cpp / test harness.

// Scalars mod L = 2^252 + 27742317777372353535851937790883648493 with 8-bit
// limbs (TweetNaCl's modL): a few hundred bytes of code where ref10's unrolled
// scalar reduction and multiply-add take kilobytes. Data-independent loops.
inline void sc_mod_l(uint8_t r[32], int64_t x[64]) {
  static const int64_t L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                                0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
  for (int i = 63; i >= 32; --i) {
    int64_t carry = 0;
    int j = i - 32;
    for (; j < i - 12; ++j) {
      x[j] += carry - 16 * x[i] * L[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= carry * 256;
    }
    x[j] += carry;
    x[i] = 0;
  }
  int64_t carry = 0;
  for (int j = 0; j < 32; ++j) {
    x[j] += carry - (x[31] >> 4) * L[j];
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  for (int j = 0; j < 32; ++j) x[j] -= carry * L[j];
  for (int i = 0; i < 32; ++i) {
    x[i + 1] += x[i] >> 8;
    r[i] = uint8_t(x[i] & 255);
  }
}
// s[0..31] = s mod L, for a 64-byte s.
inline void sc_reduce(uint8_t s[64]) {
  int64_t x[64];
  for (int i = 0; i < 64; ++i) x[i] = s[i];
  sc_mod_l(s, x);
  sodium_memzero(x, sizeof(x));
}
// s = (a * b + c) mod L.
inline void sc_muladd(uint8_t s[32], const uint8_t a[32], const uint8_t b[32], const uint8_t c[32]) {
  int64_t x[64] = {};
  for (int i = 0; i < 32; ++i) x[i] = c[i];
  for (int i = 0; i < 32; ++i)
    for (int j = 0; j < 32; ++j) x[i + j] += int64_t(a[i]) * b[j];
  sc_mod_l(s, x);
  sodium_memzero(x, sizeof(x));
}
#endif

// SHA-256, randomness and the AEAD: everything a mesh member needs.
template<class Base> class SodiumSymmetric : public Base {
 public:
#if defined(__x86_64__) || defined(__i386__) || defined(__aarch64__)
  // Hosts: sodium_init() picks SIMD implementations.
  SodiumSymmetric() { initialised_ = sodium_init() >= 0; }
#else
  // Microcontrollers: sodium_init() would only re-select the reference
  // implementations libsodium sets statically, and link salsa20 and the
  // sysrandom generator for randombytes_stir(); randomness comes from
  // ESPHome's random_bytes() instead.
  SodiumSymmetric() { initialised_ = true; }
#endif
  Digest sha256(const uint8_t *data, size_t size, const uint8_t *more = nullptr, size_t more_size = 0) override {
    Digest out{};
    crypto_hash_sha256_state state;
    if (crypto_hash_sha256_init(&state) != 0 || (size && crypto_hash_sha256_update(&state, data, size) != 0) ||
        (more_size && crypto_hash_sha256_update(&state, more, more_size) != 0) ||
        crypto_hash_sha256_final(&state, out.data()) != 0)
      out.fill(0);
    return out;
  }
  bool random(uint8_t *out, size_t size) override {
#ifdef EDGE_NET_SODIUM_SIGN
    randombytes_buf(out, size);
    return true;
#else
    return random_bytes_for_net(out, size);
#endif
  }
#ifdef EDGE_NET_NOISE_AEAD
  bool seal(const SymmetricKey &key, const uint8_t *nonce, const uint8_t *aad, size_t aad_size,
            const uint8_t *plain, size_t size, uint8_t *out) override {
    uint64_t n;
    if (!noise_nonce(nonce, n)) return false;
    crypto_stream_chacha20_ietf_session_state state;
    uint8_t block0[64];
    crypto_stream_chacha20_ietf_session_init(&state, key.data());
    bool ok = crypto_stream_chacha20_ietf_session_block0_xor(&state, block0, size ? out : nullptr,
                                                              size ? plain : nullptr, size, n) == 0 &&
              crypto_onetimeauth_poly1305_aead_mac(out + size, aad, aad_size, size ? out : block0, size,
                                                   block0) == 0;
    sodium_memzero(&state, sizeof(state));
    sodium_memzero(block0, sizeof(block0));
    return ok;
  }
  bool open(const SymmetricKey &key, const uint8_t *nonce, const uint8_t *aad, size_t aad_size,
            const uint8_t *cipher, size_t size, uint8_t *out) override {
    uint64_t n;
    if (size < 16 || !noise_nonce(nonce, n)) return false;
    size_t length = size - 16;
    crypto_stream_chacha20_ietf_session_state state;
    uint8_t block0[64], mac[16];
    crypto_stream_chacha20_ietf_session_init(&state, key.data());
    bool ok = crypto_stream_chacha20_ietf_session_block0_xor(&state, block0, nullptr, nullptr, 0, n) == 0 &&
              crypto_onetimeauth_poly1305_aead_mac(mac, aad, aad_size, length ? cipher : block0, length,
                                                   block0) == 0;
    uint8_t diff = 0;
    for (int i = 0; i < 16; ++i) diff |= uint8_t(mac[i] ^ cipher[length + i]);
    ok = ok && diff == 0 && (!length || crypto_stream_chacha20_ietf_session_xor(&state, out, cipher, length) == 0);
    sodium_memzero(&state, sizeof(state));
    sodium_memzero(block0, sizeof(block0));
    return ok;
  }

 private:
  static bool noise_nonce(const uint8_t *nonce, uint64_t &n) {
    if (nonce[0] | nonce[1] | nonce[2] | nonce[3]) return false;
    n = 0;
    for (int i = 7; i >= 0; --i) n = n << 8 | nonce[4 + i];
    return true;
  }

 public:
#else
  // ChaCha20-Poly1305 IETF: 12-byte nonce, 16-byte tag appended to ciphertext.
  bool seal(const SymmetricKey &key, const uint8_t *nonce, const uint8_t *aad, size_t aad_size,
            const uint8_t *plain, size_t size, uint8_t *out) override {
    return initialised_ && crypto_aead_chacha20poly1305_ietf_encrypt(out, nullptr, plain, size, aad, aad_size,
                                                                     nullptr, nonce, key.data()) == 0;
  }
  bool open(const SymmetricKey &key, const uint8_t *nonce, const uint8_t *aad, size_t aad_size,
            const uint8_t *cipher, size_t size, uint8_t *out) override {
    return initialised_ && size >= 16 &&
           crypto_aead_chacha20poly1305_ietf_decrypt(out, nullptr, nullptr, cipher, size, aad, aad_size, nonce,
                                                     key.data()) == 0;
  }

#endif

 protected:
  bool initialised_{false};
};
using SodiumSymmetricCrypto = SodiumSymmetric<SymmetricCrypto>;

class SodiumCrypto : public SodiumSymmetric<Crypto> {
 public:
  bool generate(PrivateKey &key) override {
    if (!initialised_ || !random(key.data(), key.size())) return false;
    PublicKey ignored;
    return public_key(key, ignored);
  }
  bool public_key(const PrivateKey &key, PublicKey &out) override {
    if (!initialised_) return false;
    ed25519_public(key.data(), out.data());
    return true;
  }
  bool sign(const PrivateKey &key, const uint8_t *data, size_t size, Signature &out) override {
    if (!initialised_) return false;
#ifdef EDGE_NET_SODIUM_SIGN
    uint8_t pk[32], sk[64];
    crypto_sign_ed25519_seed_keypair(pk, sk, key.data());
    bool ok = crypto_sign_ed25519_detached(out.data(), nullptr, data, size, sk) == 0;
    sodium_memzero(sk, sizeof(sk));
    return ok;
#else
    uint8_t az[64], nonce[64], hram[64];
    expand(key.data(), az);
    Sha512 hash;
    hash.add(az + 32, 32);
    hash.add(data, size);
    hash.finish(nonce);
    sc_reduce(nonce);
    edge_ge25519_p3 r;
    ge25519_scalarmult_base(&r, nonce);
    ge25519_p3_tobytes(out.data(), &r);
    hash.reset();
    hash.add(out.data(), 32);
    hash.add(own_public(key.data()), 32);
    hash.add(data, size);
    hash.finish(hram);
    sc_reduce(hram);
    sc_muladd(out.data() + 32, hram, az, nonce);
    sodium_memzero(az, sizeof(az));
    sodium_memzero(nonce, sizeof(nonce));
    return true;
#endif
  }
  // Strict RFC 8032 verification: canonical S and A, no small-order R or A.
  bool verify(const PublicKey &key, const uint8_t *data, size_t size, const Signature &signature) override {
    if (!initialised_) return false;
#ifdef EDGE_NET_SODIUM_SIGN
    return crypto_sign_ed25519_verify_detached(signature.data(), data, size, key.data()) == 0;
#else
    const uint8_t *s = signature.data() + 32;
    if (!sc25519_is_canonical(s) || ge25519_has_small_order(signature.data()) ||
        !ge25519_is_canonical(key.data()) || ge25519_has_small_order(key.data())) return false;
    edge_ge25519_p3 a;
    if (ge25519_frombytes_negate_vartime(&a, key.data()) != 0) return false;
    uint8_t hram[64];
    Sha512 hash;
    hash.add(signature.data(), 32);
    hash.add(key.data(), 32);
    hash.add(data, size);
    hash.finish(hram);
    sc_reduce(hram);
    edge_ge25519_p2 r;
    ge25519_double_scalarmult_vartime(&r, hram, &a, s);
    uint8_t check[32];
    ge25519_tobytes(check, &r);
    return std::memcmp(check, signature.data(), 32) == 0;
#endif
  }
  // Rejects non-canonical, off-curve and small-order peer keys and an all-zero
  // result (crypto_scalarmult_curve25519 refuses that itself).
  bool ecdh(const PrivateKey &key, const PublicKey &peer, SymmetricKey &out) override {
    if (!initialised_) return false;
    uint8_t az[64], u[32];
#ifdef EDGE_NET_SODIUM_SIGN
    crypto_hash_sha512(az, key.data(), 32);
    bool ok = crypto_sign_ed25519_pk_to_curve25519(u, peer.data()) == 0;
#else
    expand(key.data(), az);
    edge_ge25519_p3 p;
    bool ok = ge25519_is_canonical(peer.data()) && !ge25519_has_small_order(peer.data()) &&
              ge25519_frombytes(&p, peer.data()) == 0;
    if (ok) {
      // u = (1 + y) / (1 - y) = 2 / (1 - y) - 1: only invert, frombytes and
      // tobytes, which every version of the port exports (add/sub/mul are
      // header-inline in some). The round trip through bytes reduces the
      // inverse so its doubled limbs stay within tobytes' input bounds.
      edge_fe25519 t;
      fe25519_frombytes(t, peer.data());
      for (auto &limb : t) limb = -limb;
      t[0] += 1;
      fe25519_invert(t, t);
      fe25519_tobytes(u, t);
      fe25519_frombytes(t, u);
      for (auto &limb : t) limb *= 2;
      t[0] -= 1;
      fe25519_tobytes(u, t);
    }
#endif
    ok = ok && crypto_scalarmult_curve25519(out.data(), az, u) == 0;
    sodium_memzero(az, sizeof(az));
    if (!ok) out.fill(0);
    return ok;
  }
 private:
#ifdef EDGE_NET_SODIUM_SIGN
  void ed25519_public(const uint8_t *seed, uint8_t *pk) {
    uint8_t sk[64];
    crypto_sign_ed25519_seed_keypair(pk, sk, seed);
    sodium_memzero(sk, sizeof(sk));
  }
#else
  static void expand(const uint8_t *seed, uint8_t az[64]) {
    Sha512 hash;
    hash.add(seed, 32);
    hash.finish(az);
    az[0] &= 248;
    az[31] &= 127;
    az[31] |= 64;
  }
  void ed25519_public(const uint8_t *seed, uint8_t *pk) {
    uint8_t az[64];
    expand(seed, az);
    edge_ge25519_p3 a;
    ge25519_scalarmult_base(&a, az);
    ge25519_p3_tobytes(pk, &a);
    sodium_memzero(az, sizeof(az));
    std::memcpy(cached_seed_, seed, 32);
    std::memcpy(cached_public_, pk, 32);
    cached_ = true;
  }
  // A node signs with one identity; caching its public half halves signing cost.
  const uint8_t *own_public(const uint8_t *seed) {
    if (!cached_ || std::memcmp(cached_seed_, seed, 32) != 0) {
      uint8_t pk[32];
      ed25519_public(seed, pk);
    }
    return cached_public_;
  }
  uint8_t cached_seed_[32]{};
  uint8_t cached_public_[32]{};
  bool cached_{false};
#endif
};
}  // namespace esphome::edge_net
