// The ESP8266 member's AEAD (net_crypto_sodium.h with EDGE_NET_NOISE_AEAD: the
// ESPHome libsodium port's Noise ChaCha20-Poly1305 entry points) against the
// standard crypto_aead_chacha20poly1305_ietf of a full system libsodium.
// Built by tests/test_net_crypto.py with the port's patched chacha20/poly1305.
#include "components/edge_net_core/net_crypto_sodium.h"
#include <sodium.h>
#include <cstdio>
#include <cstdlib>

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #x); std::exit(1); } } while (0)

#ifndef EDGE_NET_NOISE_AEAD
#error "The port's Noise fast path was not detected"
#endif

namespace esphome::edge_net {
bool random_bytes_for_net(uint8_t *out, size_t size) { randombytes_buf(out, size); return true; }
}
using namespace esphome::edge_net;

int main() {
  CHECK(sodium_init() >= 0);
  SodiumSymmetricCrypto crypto;
  for (size_t length = 0; length <= 300; ++length) {
    SymmetricKey key;
    randombytes_buf(key.data(), key.size());
    uint8_t nonce[12] = {0};
    randombytes_buf(nonce + 4, 8);
    std::vector<uint8_t> aad(length % 41), plain(length), mine(length + 16), theirs(length + 16), back(length);
    if (!aad.empty()) randombytes_buf(aad.data(), aad.size());
    if (!plain.empty()) randombytes_buf(plain.data(), plain.size());
    CHECK(crypto.seal(key, nonce, aad.data(), aad.size(), plain.data(), plain.size(), mine.data()));
    crypto_aead_chacha20poly1305_ietf_encrypt(theirs.data(), nullptr, plain.data(), plain.size(), aad.data(),
                                              aad.size(), nullptr, nonce, key.data());
    CHECK(mine == theirs);
    // In place, as the member seals its frames.
    std::vector<uint8_t> frame(plain);
    frame.resize(length + 16);
    CHECK(crypto.seal(key, nonce, aad.data(), aad.size(), frame.data(), length, frame.data()) && frame == theirs);
    CHECK(crypto.open(key, nonce, aad.data(), aad.size(), theirs.data(), theirs.size(), back.data()) && back == plain);
    theirs[length * 7 % theirs.size()] ^= 4;
    CHECK(!crypto.open(key, nonce, aad.data(), aad.size(), theirs.data(), theirs.size(), back.data()));
    nonce[1] = 1;  // Not the Noise layout: refused, never silently truncated.
    CHECK(!crypto.seal(key, nonce, aad.data(), aad.size(), plain.data(), plain.size(), mine.data()));
  }
  std::puts("PASS member aead");
  return 0;
}
