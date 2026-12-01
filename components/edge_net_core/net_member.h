#pragma once

// Mesh members: devices too small to be mesh nodes (ESP8266, 1 MB flash) that
// reach the mesh through one entry node instead. A member runs no routing,
// rule, certificate or public-key code; it exchanges its entity states and
// commands with its entry over one AEAD session keyed by a 32-byte secret HA
// gives both of them at enrolment. The entry exports the member's entities as
// gateway topics (like zigbee2mqtt devices), so rules, failover and dedupe in
// the mesh are unchanged and the member is just an I/O device.
//
// Frame (UDP, same port as the mesh; mesh packets start "EN"):
//   "EM" version type member entry generation(2) session(8) counter(4) | AEAD
// The 20-byte header is the AAD. Handshake frames use the member key K:
//   HELLO   member -> entry, session = m (member random), empty payload
//   WELCOME entry -> member, session = e (entry random), payload m
// The nonce (make_nonce) is m or e with a HELLO/WELCOME bit. A HELLO is resent
// unchanged (same m, same bytes), and each new m gets a fresh e (a resent HELLO
// gets the identical WELCOME), so no nonce repeats under K. Both
// derive SK = HKDF(m || e, K, "ENM1" member entry generation); session frames
// (STATE, COMMAND, ACK) carry session = m and nonce = direction || counter.
// Counters only increase within a session; a replayed or reordered frame is
// dropped and the sender's retransmission (with a new counter) gets through.
// An old session cannot be replayed into a new one: e is fresh.
//
// Roaming: a member enrolled with `roam` addresses its HELLO to its last good
// entry and, unanswered for `rehandshake`, to entry 0 (ANY): every entry that
// serves the member answers with a WELCOME carrying its own ID, and the member
// keeps the first. The HELLO's m changes whenever its target does, so a HELLO
// nonce is never used with two headers; SK binds the answering entry.
#include "net_crypto.h"
#include "net_wire.h"
#include <algorithm>
#include <cstring>
#include <memory>

namespace esphome::edge_net {
constexpr uint8_t MEMBER_VERSION = 1;
constexpr size_t MEMBER_HEADER = 20, MEMBER_TAG = 16;
constexpr size_t MAX_MEMBER_TOPICS = 8;
constexpr size_t MAX_MEMBERS = 8;  // Members one entry serves.
enum class MemberType : uint8_t { HELLO = 1, WELCOME = 2, STATE = 3, COMMAND = 4, ACK = 5 };
enum class AckKind : uint8_t { STATE = 1, COMMAND = 2 };
constexpr uint8_t TO_ENTRY = 3, TO_MEMBER = 4;  // Session nonce directions.

struct MemberTiming {
  uint32_t retry{1000};       // Resend an unacknowledged frame.
  uint32_t keepalive{10000};  // Full state snapshot; doubles as the liveness signal.
  uint32_t silence{95000};    // Entry: member offline after this long without a frame.
  uint32_t rehandshake{10000};  // Member: no acknowledgement this long -> new session.
  uint32_t command_ttl{8000};   // Entry: give up a command (counted as lost).
  uint32_t claim{25000};        // Entry: carries the member while heard this recently.
};

struct MemberHeader {
  MemberType type{MemberType::HELLO};
  uint8_t member{0}, entry{0};
  uint16_t generation{0};
  std::array<uint8_t, 8> session{};
  uint32_t counter{0};
};

class MemberCodec {
 public:
  explicit MemberCodec(SymmetricCrypto &crypto) : crypto_(crypto) {}
  // Seals in place: `frame` holds MEMBER_HEADER bytes of room, then `size`
  // plaintext bytes, then MEMBER_TAG bytes of room. Returns the frame size, 0 on failure.
  size_t seal(const SymmetricKey &key, const MemberHeader &h, uint8_t direction, uint8_t *frame, size_t size) {
    uint8_t *p = frame;
    *p++ = 'E'; *p++ = 'M'; *p++ = MEMBER_VERSION; *p++ = uint8_t(h.type);
    *p++ = h.member; *p++ = h.entry; *p++ = uint8_t(h.generation >> 8); *p++ = uint8_t(h.generation);
    std::memcpy(p, h.session.data(), 8);
    p += 8;
    for (int shift = 24; shift >= 0; shift -= 8) *p++ = uint8_t(h.counter >> shift);
    auto nonce = make_nonce(h, direction);
    return crypto_.seal(key, nonce.data(), frame, MEMBER_HEADER, p, size, p) ? MEMBER_HEADER + size + MEMBER_TAG : 0;
  }
  bool seal(const SymmetricKey &key, const MemberHeader &h, uint8_t direction, const std::vector<uint8_t> &plain,
            std::vector<uint8_t> &out) {
    out.assign(MEMBER_HEADER + plain.size() + MEMBER_TAG, 0);
    if (!plain.empty()) std::memcpy(out.data() + MEMBER_HEADER, plain.data(), plain.size());
    return seal(key, h, direction, out.data(), plain.size()) != 0;
  }
  // Header only, before the key is known.
  static bool peek(const uint8_t *data, size_t size, MemberHeader &h) {
    if (size < MEMBER_HEADER + MEMBER_TAG || data[0] != 'E' || data[1] != 'M' || data[2] != MEMBER_VERSION ||
        data[3] < 1 || data[3] > 5) return false;
    h.type = MemberType(data[3]);
    h.member = data[4]; h.entry = data[5]; h.generation = uint16_t(data[6] << 8 | data[7]);
    std::memcpy(h.session.data(), data + 8, 8);
    h.counter = uint32_t(data[16]) << 24 | uint32_t(data[17]) << 16 | uint32_t(data[18]) << 8 | data[19];
    // Entry 0 (ANY) only in a roaming member's HELLO.
    return h.member && (h.entry || h.type == MemberType::HELLO);
  }
  // `plain` receives size - MEMBER_HEADER - MEMBER_TAG bytes (size is peek()ed).
  bool open(const SymmetricKey &key, const MemberHeader &h, uint8_t direction, const uint8_t *data, size_t size,
            uint8_t *plain) {
    auto nonce = make_nonce(h, direction);
    return crypto_.open(key, nonce.data(), data, MEMBER_HEADER, data + MEMBER_HEADER, size - MEMBER_HEADER, plain);
  }
  bool open(const SymmetricKey &key, const MemberHeader &h, uint8_t direction, const uint8_t *data, size_t size,
            std::vector<uint8_t> &plain) {
    plain.assign(size - MEMBER_HEADER - MEMBER_TAG, 0);
    return open(key, h, direction, data, size, plain.data());
  }
  SymmetricKey session_key(const SymmetricKey &key, const MemberHeader &h, const std::array<uint8_t, 8> &m,
                           const std::array<uint8_t, 8> &e) {
    uint8_t salt[16], info[8] = {'E', 'N', 'M', '1', h.member, h.entry, uint8_t(h.generation >> 8),
                                 uint8_t(h.generation)};
    std::memcpy(salt, m.data(), 8);
    std::memcpy(salt + 8, e.data(), 8);
    return crypto_.hkdf(salt, sizeof(salt), key.data(), key.size(), info);
  }
  SymmetricCrypto &crypto() { return crypto_; }

 private:
  // 0000 || 64-bit little-endian N, the Noise layout (so an ESP8266 member can
  // use the ChaCha20-Poly1305 its API encryption already links). Handshake:
  // N = session with the top bit 0 for HELLO, 1 for WELCOME (random m and e,
  // both under K). Session frames: N = direction << 56 | counter.
  static std::array<uint8_t, 12> make_nonce(const MemberHeader &h, uint8_t direction) {
    std::array<uint8_t, 12> n{};
    if (h.type == MemberType::HELLO || h.type == MemberType::WELCOME) {
      std::memcpy(n.data() + 4, h.session.data(), 8);
      n[11] = uint8_t((n[11] & 0x7F) | (h.type == MemberType::WELCOME ? 0x80 : 0));
    } else {
      for (int i = 0; i < 4; ++i) n[4 + i] = uint8_t(h.counter >> (8 * i));
      n[11] = direction;
    }
    return n;
  }
  SymmetricCrypto &crypto_;
};

// STATE payload: id(2) count(1) then topic(1) length(1) value, then each
// value's age(2): ms since it changed on the member when this frame was sent,
// saturating, so the mesh times a rule from the member's event. Topics are
// the member's own 1-based indices; values at most MAX_VALUE bytes.
struct MemberValue {
  uint8_t topic;
  std::string value;
  uint16_t age{0};
};
inline bool decode_values(const std::vector<uint8_t> &in, uint16_t &id, Vec<MemberValue> &values) {
  Reader r(in.data(), in.size());
  id = r.u16();
  uint8_t count = r.u8();
  if (!r.good() || count > MAX_MEMBER_TOPICS) return false;
  values.clear();
  for (uint8_t i = 0; i < count; ++i) {
    uint8_t topic = r.u8(), length = r.u8();
    if (!r.good() || !topic || topic > MAX_MEMBER_TOPICS || length > MAX_VALUE) return false;
    std::string value(length, '\0');
    if (!r.raw(reinterpret_cast<uint8_t *>(&value[0]), length)) return false;
    values.push_back({topic, std::move(value)});
  }
  for (auto &v : values) v.age = r.u16();
  return r.complete();
}

// ---------------------------------------------------------------- member --
// Platform hooks for the member side; ESPHome's component implements them.
class MemberPlatform {
 public:
  virtual uint32_t now() = 0;  // Milliseconds; wraps (the member compares differences only).
  virtual void send(const uint8_t *frame, size_t size) = 0;
  virtual void command(uint8_t topic, const std::string &value) = 0;

 protected:
  ~MemberPlatform() = default;  // Never deleted through this interface: no virtual destructor to link.
};

struct MemberCredentials {
  uint8_t member{0}, entry{0};  // entry: the preferred one.
  uint16_t generation{0};
  SymmetricKey key{};
  bool roam{false};  // May fall back to any entry that serves this member.
  bool valid() const { return member && entry && generation; }
};

// Frames are built and opened in fixed buffers on the stack (a full STATE is
// about 330 bytes), and times are 32-bit: no heap per frame and no 64-bit
// arithmetic on a member.
class MemberClient {
 public:
  MemberClient(MemberPlatform &platform, SymmetricCrypto &crypto, MemberTiming timing = {})
      : platform_(platform), codec_(crypto), timing_(timing) {}

  void set_credentials(const MemberCredentials &c) {
    credentials_ = c;
    session_entry_ = 0;
    reset_session();
  }
  const MemberCredentials &credentials() const { return credentials_; }
  void set_topic_count(uint8_t count) {
    count_ = uint8_t(std::min<size_t>(count, MAX_MEMBER_TOPICS));
    values_.reset(count_ ? new Slot[count_] : nullptr);
  }
  bool linked() const { return linked_; }
  // The entry of the current (or, unlinked, the last) session; 0 before any.
  uint8_t entry() const { return session_entry_; }
  // The last value set for a topic, or nullptr.
  const std::string *value(uint8_t topic) const {
    return topic && topic <= count_ && values_[topic - 1].known ? &values_[topic - 1].value : nullptr;
  }
  uint32_t commands_applied() const { return commands_applied_; }
  uint32_t rejected() const { return rejected_; }

  // A local entity changed. Values are coalesced: only the latest is sent.
  void set_local(uint8_t topic, const std::string &value) {
    if (!topic || topic > count_ || value.size() > MAX_VALUE) return;
    auto &slot = values_[topic - 1];
    if (slot.known && slot.value == value) return;
    slot.known = true; slot.value = value; slot.dirty = true; slot.changed = platform_.now();
  }

  void loop() {
    if (!credentials_.valid()) return;
    uint32_t now = platform_.now();
    if (!linked_) {
      if (due(now, next_hello_)) {
        // A long-unanswered HELLO gets a new m, so an entry that lost it starts
        // over cleanly; a roaming member then asks any entry.
        bool stale = hello_sent_ && now - hello_started_ > timing_.rehandshake;
        if (!hello_sent_ || stale) {
          if (stale && credentials_.roam) target_ = 0;
          codec_.crypto().random(m_.data(), m_.size());
          hello_sent_ = true;
          hello_started_ = now;
        }
        send_frame(MemberType::HELLO, credentials_.key, nullptr, 0);
        next_hello_ = now + timing_.retry * (1 + hello_tries_ / 4);
        if (hello_tries_ < 32) ++hello_tries_;
      }
      return;
    }
    if (outstanding_) {
      // Unanswered for `rehandshake` since this report was first sent (not
      // since the last ACK, which a keepalive or a change after a quiet spell
      // already exceeds): the session is gone.
      if (now - reported_ > timing_.rehandshake && now - last_ack_ > timing_.rehandshake) reset_session();
      else if (due(now, next_send_)) send_state(true);
      return;
    }
    bool dirty = false, full = due(now, next_keepalive_);
    for (uint8_t i = 0; i < count_; ++i) dirty |= values_[i].dirty;
    if (dirty || full) {
      for (uint8_t i = 0; i < count_; ++i) {
        auto &v = values_[i];
        v.in_flight = full ? v.known : v.dirty;
        v.dirty = false;
      }
      ++state_id_;
      outstanding_ = true;
      reported_ = now;
      send_state(false);
    }
  }

  // True when the frame came from the entry (authenticated), so the link may
  // address the entry where this frame came from.
  bool receive(const uint8_t *data, size_t size) {
    MemberHeader h;
    // The largest entry-to-member plaintext is a COMMAND: id(2) topic length value.
    uint8_t plain[4 + MAX_VALUE];
    if (!credentials_.valid() || !MemberCodec::peek(data, size, h) || h.member != credentials_.member ||
        h.generation != credentials_.generation || h.type == MemberType::HELLO) return false;
    if (h.type == MemberType::WELCOME ? target_ && h.entry != target_ : !linked_ || h.entry != session_entry_)
      return false;
    size_t length = size - MEMBER_HEADER - MEMBER_TAG;
    if (length > sizeof(plain)) { ++rejected_; return false; }
    if (h.type == MemberType::WELCOME) {
      if (linked_ || !hello_sent_ || length != 8 || !codec_.open(credentials_.key, h, 0, data, size, plain) ||
          std::memcmp(plain, m_.data(), 8)) { ++rejected_; return false; }
      session_key_ = codec_.session_key(credentials_.key, h, m_, h.session);
      session_entry_ = h.entry;
      linked_ = true; tx_ = 0; rx_ = 0; outstanding_ = false;
      last_ack_ = next_keepalive_ = platform_.now();  // Full snapshot at once.
      return true;
    }
    if (!linked_ || h.session != m_ || h.counter <= rx_ ||
        !codec_.open(session_key_, h, TO_MEMBER, data, size, plain)) { ++rejected_; return false; }
    rx_ = h.counter;
    if (h.type == MemberType::ACK) {
      if (length == 3 && plain[0] == uint8_t(AckKind::STATE) && outstanding_ &&
          uint16_t(plain[1] << 8 | plain[2]) == state_id_) {
        outstanding_ = false;
        last_ack_ = platform_.now();
        for (uint8_t i = 0; i < count_; ++i) values_[i].in_flight = false;
        // Keepalive measured from the last acknowledged report of any kind.
        next_keepalive_ = last_ack_ + timing_.keepalive;
      }
    } else if (h.type == MemberType::COMMAND) {
      if (length < 4 || length != 4u + plain[3] || !plain[2] || plain[2] > count_) { ++rejected_; return true; }
      uint16_t id = uint16_t(plain[0] << 8 | plain[1]);
      uint8_t topic = plain[2];
      last_ack_ = platform_.now();
      // The entry resends until acknowledged; a command is applied once.
      bool seen = false;
      for (auto r : recent_) seen |= r == id;
      if (!seen) {
        recent_[recent_index_++ % recent_.size()] = id;
        ++commands_applied_;
        platform_.command(topic, std::string(reinterpret_cast<const char *>(plain + 4), plain[3]));
      }
      uint8_t ack[3] = {uint8_t(AckKind::COMMAND), uint8_t(id >> 8), uint8_t(id)};
      send_session(MemberType::ACK, ack, sizeof(ack));
    }
    return true;
  }

 private:
  struct Slot {
    std::string value;
    bool known{false}, dirty{false}, in_flight{false};
    uint32_t changed{0};
  };
  static bool due(uint32_t now, uint32_t at) { return int32_t(now - at) >= 0; }
  void reset_session() {
    linked_ = hello_sent_ = outstanding_ = false;
    hello_tries_ = 0;
    target_ = session_entry_ ? session_entry_ : credentials_.entry;
    next_hello_ = platform_.now();
    for (uint8_t i = 0; i < count_; ++i) {
      auto &v = values_[i];
      v.dirty |= v.in_flight || v.known;
    }
  }
  void send_frame(MemberType type, const SymmetricKey &key, const uint8_t *plain, size_t size) {
    // A STATE with every topic at MAX_VALUE: count(3) + topics * (2 + value + age(2)).
    uint8_t frame[MEMBER_HEADER + 3 + MAX_MEMBER_TOPICS * (4 + MAX_VALUE) + MEMBER_TAG];
    if (size > sizeof(frame) - MEMBER_HEADER - MEMBER_TAG) return;
    MemberHeader h;
    h.type = type; h.member = credentials_.member; h.entry = type == MemberType::HELLO ? target_ : session_entry_;
    h.generation = credentials_.generation; h.session = m_;
    if (type != MemberType::HELLO) h.counter = ++tx_;
    if (size) std::memcpy(frame + MEMBER_HEADER, plain, size);
    if (size_t n = codec_.seal(key, h, type == MemberType::HELLO ? 0 : TO_ENTRY, frame, size)) platform_.send(frame, n);
  }
  void send_session(MemberType type, const uint8_t *plain, size_t size) { send_frame(type, session_key_, plain, size); }
  // Written in place (the STATE layout above), without a list of copies.
  void send_state(bool retry) {
    uint8_t plain[3 + MAX_MEMBER_TOPICS * (4 + MAX_VALUE)], *p = plain + 3;
    uint8_t count = 0;
    for (uint8_t i = 0; i < count_; ++i) {
      auto &v = values_[i];
      if (!v.in_flight) continue;
      ++count;
      *p++ = uint8_t(i + 1);
      *p++ = uint8_t(v.value.size());
      std::memcpy(p, v.value.data(), v.value.size());
      p += v.value.size();
    }
    plain[0] = uint8_t(state_id_ >> 8); plain[1] = uint8_t(state_id_); plain[2] = count;
    uint32_t now = platform_.now();
    for (uint8_t i = 0; i < count_; ++i) {
      auto &v = values_[i];
      if (!v.in_flight) continue;
      uint32_t age = std::min<uint32_t>(now - v.changed, UINT16_MAX);
      *p++ = uint8_t(age >> 8);
      *p++ = uint8_t(age);
    }
    send_session(MemberType::STATE, plain, size_t(p - plain));
    next_send_ = now + timing_.retry * (retry ? 2 : 1);
  }

  MemberPlatform &platform_;
  MemberCodec codec_;
  MemberTiming timing_;
  MemberCredentials credentials_;
  std::unique_ptr<Slot[]> values_;
  uint8_t count_{0};
  std::array<uint8_t, 8> m_{};
  SymmetricKey session_key_{};
  bool linked_{false}, hello_sent_{false}, outstanding_{false};
  uint8_t hello_tries_{0}, target_{0}, session_entry_{0};
  uint32_t next_hello_{0}, hello_started_{0}, next_send_{0}, next_keepalive_{0}, last_ack_{0}, reported_{0};
  uint32_t tx_{0}, rx_{0};
  uint16_t state_id_{0};
  std::array<uint16_t, 4> recent_{0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF};
  uint8_t recent_index_{0};
  uint32_t commands_applied_{0}, rejected_{0};
};

// ----------------------------------------------------------------- entry --
// Entry side: a full mesh node serving up to MAX_MEMBERS members. Its
// component maps member topics onto its own gateway topics.
class MemberHostPlatform {
 public:
  virtual ~MemberHostPlatform() = default;
  virtual uint64_t now() = 0;
  virtual void send(const std::vector<uint8_t> &frame) = 0;
  // A member reported a value; `online` false: the member went silent.
  // age_ms: how long before this report the value changed on the member.
  virtual void member_value(uint8_t member, uint8_t topic, const std::string &value, uint32_t age_ms) = 0;
  virtual void member_online(uint8_t member, bool online) = 0;
};

struct MemberRecord {
  uint8_t member{0};
  uint16_t generation{0};
  SymmetricKey key{};
  uint8_t topics{0};  // Member topic count.
  bool roam{false};   // Answer its HELLOs to any entry, not only to this one.
};

class MemberHost {
 public:
  MemberHost(MemberHostPlatform &platform, SymmetricCrypto &crypto, MemberTiming timing = {})
      : platform_(platform), codec_(crypto), timing_(timing) {}

  void set_entry(uint8_t entry) {
    if (entry_ == entry) return;
    entry_ = entry;
    // An authority/session boundary discards unsent commands, not pause/replay.
    for (auto &p : peers_) {
      p.commands.clear(); p.linked = p.has_pending = false;
      p.key = {}; p.pending = {}; p.rx = p.tx = 0; p.next_welcome = 0;
      bool was_online = p.online; p.online = false;
      if (was_online) platform_.member_online(p.record.member, false);
    }
  }
  // Replaces the served set; sessions of members that stay unchanged survive.
  void set_members(const Vec<MemberRecord> &records) {
    Vec<Peer> next;
    for (auto &r : records) {
      Peer peer;
      peer.record = r;
      // Members remember recent command IDs across sessions (a resent command
      // is applied once), so a rebooted entry must not restart at the same ID.
      codec_.crypto().random(reinterpret_cast<uint8_t *>(&peer.command_id), sizeof(peer.command_id));
      for (auto &old : peers_)
        if (old.record.member == r.member && old.record.generation == r.generation && old.record.key == r.key)
          peer = old, peer.record = r;
      next.push_back(std::move(peer));
    }
    for (auto &old : peers_) {
      bool kept = false;
      for (auto &p : next) kept |= p.record.member == old.record.member && p.online;
      if (old.online && !kept) platform_.member_online(old.record.member, false);
    }
    peers_ = std::move(next);
  }
  bool online(uint8_t member) const {
    auto *p = find(member);
    return p && p->online;
  }
  // Linked and heard within `claim`: this entry carries the member now. A
  // member that left stops being heard at once (it re-handshakes elsewhere).
  bool serving(uint8_t member) const {
    auto *p = find(member);
    return p && p->linked && platform_.now() - p->heard <= timing_.claim;
  }
  size_t pending_commands() const {
    size_t count = 0;
    for (auto &p : peers_) count += p.commands.size();
    return count;
  }
  uint32_t commands_lost() const { return commands_lost_; }
  uint32_t rejected() const { return rejected_; }
  Vec<MemberRecord> records() const {
    Vec<MemberRecord> out;
    for (auto &p : peers_) out.push_back(p.record);
    return out;
  }

  // Queue a command; resent until the member acknowledges or command_ttl passes.
  bool command(uint8_t member, uint8_t topic, const std::string &value) {
    auto *p = find(member);
    if (!entry_ || !p || !topic || topic > p->record.topics || value.size() > MAX_VALUE) return false;
    // A newer command for the same topic supersedes an unacknowledged one.
    p->commands.erase(std::remove_if(p->commands.begin(), p->commands.end(),
                                     [&](const Pending &c) { return c.topic == topic; }), p->commands.end());
    if (p->commands.size() >= 4) p->commands.erase(p->commands.begin()), ++commands_lost_;
    if (++p->command_id == 0xFFFF) p->command_id = 0;  // 0xFFFF marks an empty dedupe slot.
    p->commands.push_back({p->command_id, topic, value, platform_.now() + timing_.command_ttl, 0});
    return true;
  }

  void loop() {
    if (!entry_) return;
    uint64_t now = platform_.now();
    for (auto &p : peers_) {
      if (p.online && now - p.heard > timing_.silence) {
        p.online = p.linked = false;
        platform_.member_online(p.record.member, false);
      }
      for (auto it = p.commands.begin(); it != p.commands.end();) {
        if (now >= it->expires) { ++commands_lost_; it = p.commands.erase(it); continue; }
        if (p.linked && now >= it->next) {
          std::vector<uint8_t> plain;
          Writer w(plain);
          w.u16(it->id); w.u8(it->topic); w.u8(uint8_t(it->value.size()));
          w.raw(reinterpret_cast<const uint8_t *>(it->value.data()), it->value.size());
          send_session(p, MemberType::COMMAND, plain);
          it->next = now + timing_.retry;
        }
        ++it;
      }
    }
  }

  // True when the datagram was a member frame (consumed either way).
  bool receive(const uint8_t *data, size_t size) {
    MemberHeader h;
    if (!MemberCodec::peek(data, size, h)) return false;
    if (!entry_) return true;
    if (h.entry && h.entry != entry_) return true;
    auto *p = find(h.member);
    if (!h.entry && (!p || !p->record.roam)) return true;  // Another entry may serve it.
    if (!p || h.generation != p->record.generation) { ++rejected_; return true; }
    uint64_t now = platform_.now();
    std::vector<uint8_t> plain;
    if (h.type == MemberType::HELLO) {
      if (!codec_.open(p->record.key, h, 0, data, size, plain) || !plain.empty()) { ++rejected_; return true; }
      // One WELCOME per HELLO retry interval: a replayed HELLO cannot make
      // the entry spend a key derivation per datagram.
      if (now < p->next_welcome) return true;
      p->next_welcome = now + timing_.retry / 2;
      // A resent HELLO (same m) gets the same e and so the identical WELCOME:
      // whichever copy the member accepts, both sides derive the same key.
      MemberHeader w = h;
      w.entry = entry_;  // An ANY HELLO is answered with this entry's ID, which SK binds.
      if (!p->has_pending || p->pending.m != h.session) {
        p->pending.m = h.session;
        codec_.crypto().random(p->pending.e.data(), p->pending.e.size());
        p->pending.key = codec_.session_key(p->record.key, w, p->pending.m, p->pending.e);
        p->has_pending = true;
      }
      w.type = MemberType::WELCOME; w.session = p->pending.e; w.counter = 0;
      std::vector<uint8_t> frame;
      std::vector<uint8_t> echo(h.session.begin(), h.session.end());
      if (codec_.seal(p->record.key, w, 0, echo, frame)) platform_.send(frame);
      return true;
    }
    if (h.type != MemberType::STATE && h.type != MemberType::ACK) { ++rejected_; return true; }
    // The first session frame under a pending handshake makes it current.
    bool current = p->linked && h.session == p->m && h.counter > p->rx &&
                   codec_.open(p->key, h, TO_ENTRY, data, size, plain);
    if (!current) {
      if (!p->has_pending || h.session != p->pending.m ||
          !codec_.open(p->pending.key, h, TO_ENTRY, data, size, plain)) { ++rejected_; return true; }
      p->m = p->pending.m; p->key = p->pending.key; p->has_pending = false;
      p->linked = true; p->rx = 0; p->tx = 0;
      for (auto &c : p->commands) c.next = 0;
    }
    p->rx = h.counter;
    p->heard = now;
    if (!p->online) { p->online = true; platform_.member_online(p->record.member, true); }
    Reader r(plain.data(), plain.size());
    if (h.type == MemberType::ACK) {
      auto kind = r.u8();
      auto id = r.u16();
      if (r.complete() && kind == uint8_t(AckKind::COMMAND))
        p->commands.erase(std::remove_if(p->commands.begin(), p->commands.end(),
                                         [&](const Pending &c) { return c.id == id; }), p->commands.end());
      return true;
    }
    uint16_t id;
    Vec<MemberValue> values;
    if (!decode_values(plain, id, values)) { ++rejected_; return true; }
    for (auto &v : values)
      if (v.topic <= p->record.topics) platform_.member_value(p->record.member, v.topic, v.value, v.age);
    std::vector<uint8_t> ack;
    Writer w(ack);
    w.u8(uint8_t(AckKind::STATE)); w.u16(id);
    send_session(*p, MemberType::ACK, ack);
    return true;
  }

 private:
  struct Pending {
    uint16_t id;
    uint8_t topic;
    std::string value;
    uint64_t expires, next;
  };
  struct Pending0 {
    std::array<uint8_t, 8> m{}, e{};
    SymmetricKey key{};
  };
  struct Peer {
    MemberRecord record;
    bool linked{false}, online{false}, has_pending{false};
    std::array<uint8_t, 8> m{};
    SymmetricKey key{};
    Pending0 pending;
    uint32_t rx{0}, tx{0};
    uint64_t heard{0}, next_welcome{0};
    uint16_t command_id{0};
    Vec<Pending> commands;
  };
  Peer *find(uint8_t member) {
    for (auto &p : peers_) if (p.record.member == member) return &p;
    return nullptr;
  }
  const Peer *find(uint8_t member) const {
    for (auto &p : peers_) if (p.record.member == member) return &p;
    return nullptr;
  }
  void send_session(Peer &p, MemberType type, const std::vector<uint8_t> &plain) {
    MemberHeader h;
    h.type = type; h.member = p.record.member; h.entry = entry_; h.generation = p.record.generation;
    h.session = p.m; h.counter = ++p.tx;
    std::vector<uint8_t> frame;
    if (codec_.seal(p.key, h, TO_MEMBER, plain, frame)) platform_.send(frame);
  }

  MemberHostPlatform &platform_;
  MemberCodec codec_;
  MemberTiming timing_;
  uint8_t entry_{0};
  Vec<Peer> peers_;
  uint32_t commands_lost_{0}, rejected_{0};
};
}  // namespace esphome::edge_net
