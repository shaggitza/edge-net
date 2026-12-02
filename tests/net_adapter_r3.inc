// Focused actual adapter/gateway regressions. Endpoint stubs do not implement
// Node, MemberHost, MQTT framing, gateway buffering or management dispatch.
static void gateway_connect(ManagementFixture &f) {
  esphome::socket::write_budget = SIZE_MAX;
  for (int n = 0; n < 4; ++n) f.component.loop();
  CHECK(f.component.gateway().connected());
}
static std::string gateway_stream(size_t id) {
  auto &bytes = esphome::socket::streams.at(id);
  return {bytes.begin(), bytes.end()};
}
// H03/H04: an install/remove rebuild completes with one compact correlated ACK
// under the fresh session, never the full diagnostic status report.
static void compact_member_ack(const std::string &reply, uint32_t request, const char *result,
                               const std::string &session, uint32_t node, uint32_t epoch) {
  CHECK(session.size() == 16);
  for (char c : session) CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
  auto expected = "{\"schema\":2,\"request\":" + std::to_string(request) +
      ",\"result\":\"" + result + "\",\"session\":\"" + session + "\",\"node\":" +
      std::to_string(node) + ",\"epoch\":" + std::to_string(epoch) + "}";
  CHECK(reply == expected);
  CHECK(reply.find("\"topics\"") == std::string::npos && reply.find("\"counters\"") == std::string::npos);
}
static void gateway_r3() {
  using namespace esphome::socket;
  for (const std::string loss : {"gateway", "suspend", "revoke", "fault", "reset"})
    for (size_t prefix : {size_t(0), size_t(7)}) {
      ManagementFixture f; f.component.enable_gateway(); gateway_connect(f);
      auto stream = streams.size() - 1; streams[stream].clear(); auto closed = closes;
      auto old = f.component.incarnation();
      write_budget = prefix;
      f.component.command(2, "on");
      CHECK(streams[stream].size() == prefix);
      if (loss == "gateway") CHECK(f.credentials(f.anchor, f.own(2, ROLE_RELAY)).find("\"result\":\"ok\"") != std::string::npos);
      if (loss == "suspend") { PrivateKey s{}; PublicKey pk{}; CHECK(f.crypto.generate(s) && f.crypto.public_key(s, pk)); f.observe(f.signed_cert(f.seed, 2, pk)); }
      if (loss == "revoke") f.observe(f.own(2, ROLE_REVOKED));
      if (loss == "fault") { f.store.fail_at = f.store.writes + 1; f.credentials(f.anchor, f.own(2)); CHECK(f.component.node().fault()); }
      if (loss == "reset") { PrivateKey s{}; PublicKey pk{}; CHECK(f.crypto.generate(s) && f.crypto.public_key(s, pk)); f.credentials(pk, f.signed_cert(s, 1, f.component.node().public_key())); }
      // Synchronous discard BEFORE another loop/write-ready notification. Even
      // partial MQTT output must abandon this stream, not splice its remainder.
      if (closes != closed + 1) {
        std::printf("R2 pre-loss bytes=%zu unsent command prefix=%zu\n", streams[stream].size(), prefix);
        write_budget = SIZE_MAX; f.component.loop();
        std::printf("R2 post-loss socket bytes=%zu contains_set=%d\n", streams[stream].size(),
                    gateway_stream(stream).find("/set") != std::string::npos);
      }
      CHECK(closes == closed + 1 && !f.component.gateway().connected());
      CHECK((f.component.incarnation() == old) == (loss == "gateway"));
      write_budget = SIZE_MAX; f.component.loop();
      CHECK(streams[stream].size() == prefix);
      if (loss == "gateway") {
        f.component.command(1, "on"); CHECK(f.native.calls == 1 && f.native.state);
        f.component.command(2, "on"); CHECK(streams[stream].size() == prefix);
      }
      if (loss != "fault") f.credentials(f.anchor, f.own(10));
      // Fault cannot recover in this boot; read-only broker reconnection still
      // runs. Other cases regain authorization but NEVER the old command.
      esphome::sdk_millis += 31000; gateway_connect(f);
      CHECK(streams[stream].size() == prefix);
      auto fresh = streams.size() - 1;
      CHECK(fresh != stream && gateway_stream(fresh).find("/set") == std::string::npos);
      if (loss != "fault") {
        f.component.command(2, "off");
        CHECK(gateway_stream(fresh).find("zigbee2mqtt/bulb/set") != std::string::npos);
        CHECK(gateway_stream(fresh).find("OFF") != std::string::npos);
      } else {
        f.component.command(2, "off"); CHECK(gateway_stream(fresh).find("/set") == std::string::npos);
      }
      std::printf("PASS actual gateway loss=%s partial=%zu no replay/new authorization control\n", loss.c_str(), prefix);
    }
  // Same-authority deferred writes remain supported, and the unchanged cap is
  // not replaced by an unbounded queue. Backpressure drops excess commands.
  ManagementFixture f; f.component.enable_gateway(); gateway_connect(f);
  auto stream = streams.size() - 1; streams[stream].clear();
  auto drops = f.component.gateway().dropped();
  esphome::socket::write_budget = 0;
  for (int n = 0; n < 300; ++n) f.component.command(2, "on");
  CHECK(f.component.gateway().dropped() > drops && streams[stream].empty());
  esphome::socket::write_budget = SIZE_MAX; f.component.loop();
  CHECK(streams[stream].size() <= 8192 && gateway_stream(stream).find("/set") != std::string::npos);
  // With no actuator bytes pending, role loss does not disable read-only
  // ingestion/refresh/keepalive or churn its stream on inactive-loop purges.
  ManagementFixture read; read.component.enable_gateway(); gateway_connect(read);
  auto read_stream = streams.size()-1; auto closed = closes;
  read.credentials(read.anchor, read.own(2, ROLE_RELAY));
  read.observe(read.own(3, ROLE_REVOKED));
  for (int n=0; n<4; ++n) read.component.loop();
  CHECK(read.component.gateway().connected() && closes == closed);
  esphome::sdk_millis += 10001; read.component.loop();
  CHECK(read.component.gateway().connected() && streams.size()-1 == read_stream);
  CHECK(gateway_stream(read_stream).find("/get") != std::string::npos && gateway_stream(read_stream).find("/set") == std::string::npos);
  std::puts("PASS actual adapter gateway EAGAIN/partial/loss/no-replay/bounded authorized and read-only streams");
}
static std::vector<uint8_t> completion_bundle(ManagementFixture &f, uint32_t epoch) {
  Catalog cat; cat.epoch = epoch; std::vector<uint8_t> body, bytes;
  CHECK(encode_catalog_body(cat, body) && f.crypto.sign(f.seed, body.data(), body.size(), cat.signature));
  CHECK(encode_bundle(cat, {}, bytes)); return bytes;
}
static void completion_r3(const std::string &scenario) {
  ManagementFixture f; f.catalog(7); f.trace("active");
  PrivateKey seed{}; PublicKey anchor{};
  CHECK(f.crypto.generate(seed) && f.crypto.public_key(seed, anchor));
  bool recovery = scenario.find("recovery") == 0;
  bool inactive = recovery || scenario.find("inactive") != std::string::npos;
  if (inactive) f.observe(f.signed_cert(f.seed, 2, anchor));
  f.component.loop(); f.trace("before");
  auto old_reply = f.issue("unbound", "status");
  std::printf("TRACE old_reply %s\n", old_reply.c_str());
  auto old = f.component.incarnation();
  auto publications = f.reply.publications; auto history = f.reply.history.size();
  bool reset = scenario.empty() || scenario.find("reset") == 0;
  if (reset) {
    size_t step = scenario.empty() ? 4 : size_t(scenario.back() - '0');
    CHECK(step >= 1 && step <= 4);
    f.store.fail_at = f.store.writes + step;
    f.store.commit_false = scenario.empty() || scenario.find("after") != std::string::npos;
    f.credentials(anchor, f.signed_cert(seed, 1, f.component.node().public_key()));
    CHECK(f.component.node().fault() && f.component.incarnation() != old);
    AdapterStore saved; saved.records = f.store.records;
    AdapterProbe reboot; esphome::switch_::Switch native; esphome::text_sensor::TextSensor status;
    reboot.init(saved, native, status);
    if (step == 4 && f.store.commit_false)
      CHECK(reboot.node().mesh_usable() && !reboot.node().fault() && reboot.node().anchor() == anchor);
  } else if (scenario == "cert" || scenario.find("cert_fault") == 0) {
    if (scenario != "cert") { f.store.fail_at = f.store.writes + 1; f.store.commit_false = scenario.find("after") != std::string::npos; }
    f.issue(old, "cert", ",\"cert\":\"" + management_hex(f.own(3, ROLE_REVOKED)) + "\"");
    CHECK(!f.component.mesh_usable() && f.component.incarnation() != old);
    CHECK(scenario == "cert" ? f.component.node().revoked() : f.component.node().fault());
  } else if (recovery) {
    if (scenario != "recovery") { f.store.fail_at = f.store.writes + 1; f.store.commit_false = scenario.find("after") != std::string::npos; }
    f.credentials(f.anchor, f.own(3));
    CHECK(scenario == "recovery" ? f.component.mesh_usable() : f.component.node().fault());
  } else if (scenario == "renew" || scenario == "invalid" || scenario.find("renew_fault") == 0) {
    auto cert = f.own(2);
    if (scenario == "invalid") cert.back() ^= 1;
    if (scenario.find("renew_fault") == 0) { f.store.fail_at = f.store.writes + 1; f.store.commit_false = scenario.find("after") != std::string::npos; }
    f.credentials(f.anchor, cert);
  } else if (scenario == "bundle_fault") {
    // Rule-store failure loses keeping, NOT whole authority: explicit same-
    // context STORAGE_FAILED must not accidentally be suppressed.
    auto bytes = completion_bundle(f, 8); auto digest = f.crypto.sha256(bytes.data(), bytes.size());
    f.issue(old, "begin", ",\"size\":" + std::to_string(bytes.size()) + ",\"sha256\":\"" + management_hex(digest) + "\"");
    f.issue(old, "chunk", ",\"offset\":0,\"data\":\"" + management_hex(bytes) + "\"");
    publications = f.reply.publications; history = f.reply.history.size();
    f.store.fail_at = f.store.writes + 1; f.issue(old, "commit");
    CHECK(f.component.node().store_failed() && f.component.mesh_usable() && f.component.incarnation() == old);
  } else CHECK(false);
  CHECK(f.reply.publications == publications + (f.component.incarnation() == old ? 1 : 0));
  std::printf("TRACE mutation {\"request\":%u}\n", f.request_id);
  std::printf("TRACE completion_status %s\n", f.status.state.c_str());
  std::printf("TRACE completion_reply %s\n", f.reply.history.size() == history ? "null" : f.reply.state.c_str());
  f.trace("current");
  std::puts("PASS actual adapter completion context and storage controls");
}

class R3MemberLink : public Link {
 public:
  Vec<std::vector<uint8_t>> frames;
  bool send(const std::vector<uint8_t> &f, NodeId) override { frames.push_back(f); return true; }
  void send_member(const std::vector<uint8_t> &f, uint8_t) override { frames.push_back(f); }
};
class R3MemberPlatform : public MemberPlatform {
 public:
  Vec<std::vector<uint8_t>> frames; unsigned effects{0};
  uint32_t now() override { return 10000; }
  void send(const uint8_t *p, size_t n) override { frames.emplace_back(p, p+n); }
  void command(uint8_t, const std::string &) override { ++effects; }
};
static void controls_r3(const std::string &directory) {
  ManagementFixture f; R3MemberLink link; R3MemberPlatform mp;
  f.component.attach_member_link(&link);
  MemberClient member(mp, f.crypto); MemberCredentials creds{7, 1, 1, {}, true};
  member.set_credentials(creds); member.set_topic_count(1); member.set_local(1, "off");
  auto handshake = [&]() {
    for (int n=0; n<2; ++n) {
      member.loop(); auto frames = std::move(mp.frames); mp.frames.clear();
      for (auto &frame : frames) f.component.receive(1, frame.data(), frame.size());
      frames = std::move(link.frames); link.frames.clear();
      for (auto &frame : frames) member.receive(frame.data(), frame.size());
    }
  };
  handshake(); CHECK(member.linked() && f.component.members().serving(7));
  f.component.command(2, "on"); CHECK(f.component.members().pending_commands() == 1 && mp.effects == 0);
  auto *ble = f.component.add_ble(2); CHECK(ble->send({0xFA,0xCE}, BROADCAST));
  ble->loop(); auto stops = ble_stops; CHECK(ble->send({0xCA,0xFE}, BROADCAST));
  auto old = f.component.incarnation(); f.credentials(f.anchor, f.own(2, ROLE_RELAY));
  CHECK(f.component.members().pending_commands() == 0 && ble_stops == stops + 1 && f.component.incarnation() == old);
  f.component.command(1, "on"); CHECK(f.native.calls == 1);
  f.credentials(f.anchor, f.own(3)); f.component.loop(); member.set_credentials(creds); handshake(); f.component.loop();
  CHECK(mp.effects == 0 && !second_marker);
  // A real member/topic rebuild while the actual gateway has an unsent frame.
  f.component.enable_gateway(); gateway_connect(f);
  auto stream = esphome::socket::streams.size()-1; auto closes = esphome::socket::closes;
  esphome::socket::write_budget = 0; f.component.command(2, "on");
  f.component.prepare_rebuild(directory, f.store); f.stage(); f.trace("pre_rebuild");
  auto publications = f.reply.publications; auto calls = sdk_management_random_calls;
  old = f.component.incarnation();
  auto rebuild = ++f.request_id;
  f.component.request("{\"schema\":2,\"request\":" + std::to_string(rebuild) +
      ",\"session\":\"" + old + "\",\"op\":\"member\",\"member\":8,\"generation\":1,\"key\":\"" +
      management_hex(SymmetricKey{}) + "\",\"topics\":\"1switch.other\"}");
  CHECK(f.component.incarnation() != old && sdk_management_random_calls == calls + 2 && !f.component.node().fault());
  CHECK(!f.component.staged() && f.reply.publications == publications + 1);
  compact_member_ack(f.reply.state, rebuild, "ok", f.component.incarnation(),
                     f.component.node().id(), f.component.node().epoch());
  CHECK(esphome::socket::closes == closes + 1 && !f.component.gateway().connected());
  esphome::socket::write_budget = SIZE_MAX; esphome::sdk_millis += 31000; gateway_connect(f);
  CHECK(gateway_stream(stream).find("/set") == std::string::npos && gateway_stream(esphome::socket::streams.size()-1).find("/set") == std::string::npos);
  f.trace("rebuilt");
  std::printf("TRACE rebuild_request {\"request\":%u}\n", f.request_id);
  auto context = f.component.incarnation(); auto boot = f.component.node().boot_count();
  for (auto op : {"member", "downgrade"}) {
    CHECK(f.issue(old, op, ",\"value\":true").find("\"result\":\"conflict\"") != std::string::npos);
    CHECK(f.component.incarnation() == context && f.component.node().boot_count() == boot);
  }
  // Reentrant SDK publication: nested fresh status ID must complete normally;
  // the outer changed-context mutation ID must still never receive a reply.
  ManagementFixture g; PrivateKey s{}; PublicKey pk{};
  CHECK(g.crypto.generate(s) && g.crypto.public_key(s, pk)); g.observe(g.signed_cert(g.seed, 2, pk)); g.component.loop();
  bool entered = false;
  g.status.callback = [&](const std::string &) {
    if (entered) return; entered = true;
    g.component.request("{\"schema\":2,\"request\":900001,\"op\":\"status\"}");
  };
  auto count = g.reply.history.size();
  g.component.request("{\"schema\":2,\"request\":900000,\"session\":\"" + g.component.incarnation() +
      "\",\"op\":\"credentials\",\"anchor\":\"" + management_hex(g.anchor) + "\",\"cert\":\"" + management_hex(g.own(3)) + "\"}");
  CHECK(entered && g.component.mesh_usable() && g.reply.history.size() == count + 1);
  CHECK(g.reply.state.find("\"request\":900001,") != std::string::npos);
  g.status.callback = {};
  std::puts("PASS actual adapter independent member/BLE/native/rebuild/reentrant completion controls");
}
