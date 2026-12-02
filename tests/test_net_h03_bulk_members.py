"""W10-DS3: bulk member enrollment and post-rotation session adoption.

Fail-first regressions for the two MAJOR findings of W9-DS4:

* W9-DS4 #1 -- a single named HA client installing six consecutive members
  rotates the firmware management session on every install.  The device has
  four bounded mutation-receipt slots, and a named client keeps its completed
  receipt across the rotation, so the next install must reclaim *its own*
  prior-session slot instead of answering ``busy``.  The four-slot saturation
  guarantee for four *distinct* clients must survive: a fifth distinct client
  still receives a correlated ``busy`` and applies nothing.
* W9-DS4 #2 -- a rotating ``member`` ACK may carry the freshly rotated session
  before any full status sample arrives.  ``NetNodeClient`` must adopt that
  session for the next mutation; otherwise the next payload carries the stale
  pre-rotation session and the firmware refuses it with ``conflict``.

W10-Astra1 adds two targeted regressions in the same host-probe style:

* A1 -- a staged bundle upload (``begin``/``chunk``/``commit``) belongs to the
  client that began it.  Another client gets a correlated ``busy`` for all
  three verbs and cannot damage the owner's staged bytes or sha256; an
  abandoned claim expires after ``RECEIPT_TTL_MS`` instead of wedging the lane.
* R06 -- ``SocketLink::send()`` must propagate ``sendto()``: ``-1`` and a short
  write are dropped datagrams and return ``false``, an exact write returns
  ``true``.  This half compiles the real ``SocketLink`` against a controllable
  stub ``socket::Socket``; no socket is ever opened.

The firmware half compiles and runs the real ``components/edge_net`` request
path (only the ESPHome SDK is stubbed).  The host half runs the real
``NetNodeClient`` against the deterministic native API double.  No sockets,
hardware, radio, MQTT, Home Assistant server or production device participates.
"""

import asyncio
import subprocess
from pathlib import Path

import pytest
from test_net_mgmt_h03_h04 import FLAGS, STUBS
from test_net_transport import connected
from test_net_transport import make_client as make_client

ROOT = Path(__file__).resolve().parents[1]

# Host probe.  Reuse the W4-DS2 fixture (stub SDK, real Node/crypto/member
# code) by renaming its entry point, then add the bulk-enrollment scenarios.
PROBE = r"""
#define main edge_net_w4ds2_probe_main
#include "tests/net_mgmt_h03_h04.cpp"
#undef main

#include <cstdio>
#include <string>
#include <vector>

static unsigned w10_failures = 0;
static const char *w10_mode = "?";

static void report(bool condition, const std::string &check, const std::string &detail = "") {
  std::printf("W10DS3 %s %s %s %s\n", w10_mode, check.c_str(), condition ? "PASS" : "FAIL",
              detail.c_str());
  if (!condition) ++w10_failures;
}

static std::string member_fields(uint32_t member, uint8_t seed) {
  std::vector<uint8_t> key(32, seed);
  return ",\"member\":" + std::to_string(member) + ",\"generation\":1,\"key\":\"" +
         hex_bytes(key) + "\",\"topics\":\"1member.chain" + std::to_string(member) + "\"";
}

static void check_ok(const std::string &check, const Outcome &out) {
  report(out.replied, check + ".replied", out.replied ? "" : "no correlated reply");
  if (!out.replied) return;
  std::string result, session;
  uint64_t request = 0;
  bool have_result = json_string(out.body, "result", result);
  bool have_request = json_number(out.body, "request", request);
  bool have_session = json_string(out.body, "session", session);
  report(have_result && result == "ok", check + ".result", result);
  report(have_request && request == out.request, check + ".request",
         std::to_string(request) + " expected " + std::to_string(out.request));
  report(have_session && session == out.current_session, check + ".session",
         session + " expected " + out.current_session);
  report(out.context_changed, check + ".rotated",
         out.context_changed ? "" : "member install did not rotate the session");
  report(!out.status_published, check + ".no_full_status",
         out.status_published ? "full diagnostic status was published" : "");
}

static void mode_bulk() {
  w10_mode = "bulk";
  Fixture fixture;
  const std::string client = client_id(9);
  std::string session = fixture.component.session();
  bool all_ok = true;
  for (uint32_t member = 1; member <= 6; ++member) {
    auto out = fixture.issue_client(session, "member", member_fields(member, uint8_t(0x20 + member)),
                                    client);
    check_ok("install_" + std::to_string(member), out);
    std::string result;
    all_ok = all_ok && out.replied && json_string(out.body, "result", result) && result == "ok";
    session = out.current_session;
  }
  report(all_ok, "bulk.all_six_ok", all_ok ? "" : "a same-client install was refused");
}

static void mode_distinct() {
  w10_mode = "distinct";
  Fixture fixture;
  for (uint32_t generation = 2; generation <= 5; ++generation) {
    auto out = fixture.issue_client(fixture.component.session(), "credentials",
                                    fixture.credential_fields(generation), client_id(generation));
    std::string result;
    bool ok = out.replied && json_string(out.body, "result", result) && result == "ok";
    report(ok, "held_" + std::to_string(generation) + ".result", result);
  }
  const std::string session = fixture.component.session();
  auto busy = fixture.issue_client(session, "credentials", fixture.credential_fields(6),
                                   client_id(6));
  std::string result, reply_session;
  uint64_t request = 0;
  bool have_result = json_string(busy.body, "result", result);
  bool have_session = json_string(busy.body, "session", reply_session);
  bool have_request = json_number(busy.body, "request", request);
  report(busy.replied && have_result && result == "busy", "fifth.busy", result);
  report(have_request && request == busy.request, "fifth.request", std::to_string(request));
  report(have_session && reply_session == session, "fifth.session", reply_session);
  report(!busy.status_published, "fifth.no_full_status",
         busy.status_published ? "full diagnostic status was published" : "");
  report(fixture.component.node().observed_generation() == 5, "fifth.no_side_effect",
         "observed generation " + std::to_string(fixture.component.node().observed_generation()));
}

// A correlated compact reply with the expected result, for the staging lane.
static void check_reply(const std::string &check, const Outcome &out, const char *expected) {
  report(out.replied, check + ".replied", out.replied ? "" : "no correlated reply");
  if (!out.replied) return;
  std::string value, session;
  uint64_t request = 0;
  bool have_result = json_string(out.body, "result", value);
  bool have_request = json_number(out.body, "request", request);
  bool have_session = json_string(out.body, "session", session);
  report(have_result && value == expected, check + ".result", value);
  report(have_request && request == out.request, check + ".request",
         std::to_string(request) + " expected " + std::to_string(out.request));
  report(have_session && session == out.request_session, check + ".session",
         session + " expected " + out.request_session);
  report(!out.context_changed, check + ".stable_session",
         out.context_changed ? "a staging op rotated the management session" : "");
  report(!out.status_published, check + ".no_full_status",
         out.status_published ? "full diagnostic status was published" : "");
}

static std::vector<uint8_t> catalog_bundle(Fixture &fixture, uint32_t epoch) {
  Catalog catalog;
  catalog.epoch = epoch;
  std::vector<uint8_t> body, bytes;
  if (!encode_catalog_body(catalog, body) ||
      !fixture.crypto.sign(fixture.seed, body.data(), body.size(), catalog.signature) ||
      !encode_bundle(catalog, {}, bytes)) {
    std::fprintf(stderr, "fixture: bundle encoding failed\n");
    std::exit(2);
  }
  return bytes;
}

static std::string begin_fields(const std::vector<uint8_t> &bytes, const Digest &digest) {
  return ",\"size\":" + std::to_string(bytes.size()) + ",\"sha256\":\"" + hex_bytes(digest) + "\"";
}

static std::string chunk_fields(size_t offset, const std::vector<uint8_t> &bytes) {
  return ",\"offset\":" + std::to_string(offset) + ",\"data\":\"" + hex_bytes(bytes) + "\"";
}

static void mode_staging() {
  w10_mode = "staging";
  // Client B must not be able to hijack, reset or commit another client's
  // staged upload: per-client isolation, correlated busy, and A's bytes intact.
  {
    Fixture fixture;
    const std::string a = client_id(1), b = client_id(2);
    auto bundle = catalog_bundle(fixture, 1);
    auto digest = fixture.crypto.sha256(bundle.data(), bundle.size());
    const size_t split = bundle.size() / 2;
    std::vector<uint8_t> first(bundle.begin(), bundle.begin() + split);
    std::vector<uint8_t> rest(bundle.begin() + split, bundle.end());
    std::vector<uint8_t> other{0xde, 0xad, 0xbe, 0xef};
    auto other_digest = fixture.crypto.sha256(other.data(), other.size());
    const std::string session = fixture.component.session();

    check_reply("a.begin", fixture.issue_client(session, "begin", begin_fields(bundle, digest), a),
                "ok");
    check_reply("a.chunk1", fixture.issue_client(session, "chunk", chunk_fields(0, first), a), "ok");

    // B races A's open upload with all three staging verbs.
    check_reply("b.begin",
                fixture.issue_client(session, "begin", begin_fields(other, other_digest), b), "busy");
    check_reply("b.chunk", fixture.issue_client(session, "chunk", chunk_fields(0, other), b), "busy");
    check_reply("b.commit", fixture.issue_client(session, "commit", "", b), "busy");

    // A's staged bytes and sha256 survived B's attempts.
    check_reply("a.chunk2",
                fixture.issue_client(session, "chunk", chunk_fields(split, rest), a), "ok");
    check_reply("a.commit", fixture.issue_client(session, "commit", "", a), "ok");
    report(fixture.component.node().epoch() == 1, "a.commit.installed_epoch",
           std::to_string(fixture.component.node().epoch()));
  }
  // An abandoned upload must not wedge the lane: its staging claim expires.
  {
    Fixture fixture;
    const std::string a = client_id(3), b = client_id(4);
    auto bundle = catalog_bundle(fixture, 2);
    auto digest = fixture.crypto.sha256(bundle.data(), bundle.size());
    auto other = catalog_bundle(fixture, 3);
    auto other_digest = fixture.crypto.sha256(other.data(), other.size());
    const std::string session = fixture.component.session();

    check_reply("ttl.a.begin",
                fixture.issue_client(session, "begin", begin_fields(bundle, digest), a), "ok");
    // The staging claim (RECEIPT_TTL_MS = 60 000 ms) is measured on the
    // monotonic clock the component reads; advance it past the window.
    esphome::sdk_millis += 70000;
    check_reply("ttl.b.begin_after_expiry",
                fixture.issue_client(session, "begin", begin_fields(other, other_digest), b), "ok");
  }
}

int main(int argc, char **argv) {
  if (sodium_init() < 0) {
    std::fprintf(stderr, "sodium_init failed\n");
    return 2;
  }
  std::string mode = argc > 1 ? argv[1] : "";
  if (mode.empty() || mode == "bulk") mode_bulk();
  if (mode.empty() || mode == "distinct") mode_distinct();
  if (mode.empty() || mode == "staging") mode_staging();
  if (w10_failures) {
    std::printf("W10DS3 RESULT FAIL %u\n", w10_failures);
    return 1;
  }
  std::puts("W10DS3 RESULT PASS");
  return 0;
}
"""

# W10-Astra1 R06 probe: the real SocketLink::send()/transmit() compiled against
# a controllable stub socket::Socket, so a failed or short sendto() is observable.
SOCKET_STUBS = {
    **STUBS,
    'esphome/components/network/util.h': '''#pragma once
namespace esphome::network {
inline bool is_connected() { return true; }
}
''',
    'esphome/components/socket/socket.h': '''#pragma once
#include <cstddef>
#include <functional>
#include <memory>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
namespace esphome::socket {
class Socket {
 public:
  virtual ~Socket() = default;
  virtual int setsockopt(int level, int optname, const void *optval, socklen_t optlen) = 0;
  virtual int bind(const struct sockaddr *addr, socklen_t addrlen) = 0;
  virtual int setblocking(bool blocking) = 0;
  virtual ssize_t sendto(const void *buf, size_t len, int flags, const struct sockaddr *addr,
                         socklen_t addrlen) = 0;
  virtual ssize_t recvfrom(void *buf, size_t len, struct sockaddr *addr, socklen_t *addrlen) = 0;
};
// Host-test seam: the probe installs the Socket whose sendto() it controls.
inline std::function<std::unique_ptr<Socket>()> factory;
inline std::unique_ptr<Socket> socket_loop_monitored(int, int, int) {
  return factory ? factory() : nullptr;
}
inline socklen_t set_sockaddr(struct sockaddr *addr, socklen_t addrlen, const char *, uint16_t port) {
  auto *in = reinterpret_cast<struct sockaddr_in *>(addr);
  in->sin_family = AF_INET;
  in->sin_port = htons(port);
  in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return addrlen;
}
}  // namespace esphome::socket
''',
}

SOCKET_PROBE = r"""
#include "components/edge_net/edge_net.cpp"

#include <cstdio>
#include <vector>

using namespace esphome::edge_net;

namespace {
unsigned failures = 0;
void check(bool condition, const char *name, const char *detail = "") {
  std::printf("W10SOCK %s %s %s\n", name, condition ? "PASS" : "FAIL", detail);
  if (!condition) ++failures;
}

// sendto() outcome the probe selects: 0 exact, 1 error, 2 short write.
struct ProbeSocket : esphome::socket::Socket {
  int mode{0};
  int setsockopt(int, int, const void *, socklen_t) override { return 0; }
  int bind(const struct sockaddr *, socklen_t) override { return 0; }
  int setblocking(bool) override { return 0; }
  ssize_t sendto(const void *, size_t length, int, const struct sockaddr *, socklen_t) override {
    if (mode == 1) return -1;
    if (mode == 2) return ssize_t(length) - 1;
    return ssize_t(length);
  }
  ssize_t recvfrom(void *, size_t, struct sockaddr *, socklen_t *) override { return -1; }
};
ProbeSocket *active_socket = nullptr;
}  // namespace

int main() {
  if (sodium_init() < 0) return 2;
  esphome::socket::factory = [] {
    auto opened = std::make_unique<ProbeSocket>();
    active_socket = opened.get();
    return opened;
  };
  SocketLink link(nullptr, 1, 5000, "255.255.255.255", false);
  link.receive_one();  // Opens the probe socket; no datagram is waiting.
  if (!active_socket) {
    std::fprintf(stderr, "probe: socket factory was not used\n");
    return 2;
  }
  const std::vector<uint8_t> datagram{'N', 'L', 1, 2};
  active_socket->mode = 0;
  check(link.send(datagram, BROADCAST), "exact.returns_true");
  active_socket->mode = 1;
  check(!link.send(datagram, BROADCAST), "sendto_error.returns_false");
  active_socket->mode = 2;
  check(!link.send(datagram, BROADCAST), "short_write.returns_false");
  if (failures) {
    std::printf("W10SOCK RESULT FAIL %u\n", failures);
    return 1;
  }
  std::puts("W10SOCK RESULT PASS");
  return 0;
}
"""


@pytest.fixture(scope='module')
def probe_binary(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('net-h03-bulk-members')
    for name, content in STUBS.items():
        path = directory / 'sdk' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    source = directory / 'probe.cpp'
    source.write_text(PROBE)
    binary = directory / 'net_h03_bulk_members'
    result = subprocess.run(
        ['g++', *FLAGS, '-I', str(directory / 'sdk'), '-I', str(ROOT),
         '-I', str(component_include_dir), str(source), '-o', str(binary), '-lsodium'],
        capture_output=True, text=True, timeout=240, check=False,
    )
    assert result.returncode == 0, result.stderr[-8000:]
    return binary


def run(binary, mode):
    result = subprocess.run([str(binary), mode], capture_output=True, text=True, timeout=180,
                            check=False)
    output = result.stdout + result.stderr
    checks = {}
    for line in result.stdout.splitlines():
        parts = line.split(' ', 4)
        if len(parts) >= 4 and parts[0] == 'W10DS3' and parts[2] != 'RESULT':
            checks[parts[2]] = parts[3] == 'PASS'
    return result.returncode, output, checks


@pytest.fixture(scope='module')
def socket_probe_binary(tmp_path_factory, component_include_dir):
    directory = tmp_path_factory.mktemp('net-h03-socket-send')
    for name, content in SOCKET_STUBS.items():
        path = directory / 'sdk' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    source = directory / 'probe.cpp'
    source.write_text(SOCKET_PROBE)
    binary = directory / 'net_h03_socket_send'
    result = subprocess.run(
        ['g++', *FLAGS, '-DUSE_SOCKET_IMPL_BSD_SOCKETS', '-I', str(directory / 'sdk'),
         '-I', str(ROOT), '-I', str(component_include_dir), str(source), '-o', str(binary),
         '-lsodium'],
        capture_output=True, text=True, timeout=240, check=False,
    )
    assert result.returncode == 0, result.stderr[-8000:]
    return binary


def run_socket(binary):
    result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=180,
                            check=False)
    output = result.stdout + result.stderr
    checks = {}
    for line in result.stdout.splitlines():
        parts = line.split(' ', 3)
        if len(parts) >= 3 and parts[0] == 'W10SOCK' and parts[1] != 'RESULT':
            checks[parts[1]] = parts[2] == 'PASS'
    return result.returncode, output, checks


def test_one_named_client_installs_six_rotating_members_without_busy(probe_binary):
    """Six back-to-back member installs by one client reclaim its own slot."""
    code, output, checks = run(probe_binary, 'bulk')
    assert code == 0, (
        'one named client installing six consecutive members must never be told busy: each '
        'install rotates the management session and must reclaim the client\'s prior-session '
        'receipt slot\n' + output
    )
    for member in range(1, 7):
        label = f'install_{member}'
        assert checks.get(f'{label}.replied') is True, output
        assert checks.get(f'{label}.result') is True, output
        assert checks.get(f'{label}.request') is True, output
        assert checks.get(f'{label}.session') is True, output
        assert checks.get(f'{label}.rotated') is True, output
        assert checks.get(f'{label}.no_full_status') is True, output
    assert checks.get('bulk.all_six_ok') is True, output


def test_four_distinct_clients_still_saturate_the_receipt_slots(probe_binary):
    """Same-client reclaim must not weaken the fifth-distinct-client busy lane."""
    code, output, checks = run(probe_binary, 'distinct')
    assert code == 0, (
        'four distinct named clients must still hold all four receipt slots, so a fifth '
        'distinct client gets a correlated busy without applying its mutation\n' + output
    )
    for generation in range(2, 6):
        assert checks.get(f'held_{generation}.result') is True, output
    assert checks.get('fifth.busy') is True, output
    assert checks.get('fifth.request') is True, output
    assert checks.get('fifth.session') is True, output
    assert checks.get('fifth.no_full_status') is True, output
    assert checks.get('fifth.no_side_effect') is True, output


def test_staging_upload_is_isolated_per_client_and_expires_after_ttl(probe_binary):
    """W10-Astra1 A1: a bundle upload belongs to the client that began it."""
    code, output, checks = run(probe_binary, 'staging')
    assert code == 0, (
        'a staged bundle upload must be owned by the client that sent begin: another client '
        'must get correlated busy for begin/chunk/commit, the owner\'s bytes must install '
        'unchanged, and an abandoned claim must expire (RECEIPT_TTL_MS) instead of wedging '
        'the lane\n' + output
    )
    for label in ('a.begin', 'a.chunk1', 'a.chunk2', 'a.commit', 'ttl.a.begin',
                  'ttl.b.begin_after_expiry'):
        assert checks.get(f'{label}.replied') is True, output
        assert checks.get(f'{label}.result') is True, output
        assert checks.get(f'{label}.request') is True, output
        assert checks.get(f'{label}.session') is True, output
        assert checks.get(f'{label}.stable_session') is True, output
        assert checks.get(f'{label}.no_full_status') is True, output
    for label in ('b.begin', 'b.chunk', 'b.commit'):
        assert checks.get(f'{label}.replied') is True, output
        assert checks.get(f'{label}.result') is True, output  # result == busy
        assert checks.get(f'{label}.request') is True, output
        assert checks.get(f'{label}.session') is True, output
        assert checks.get(f'{label}.stable_session') is True, output
        assert checks.get(f'{label}.no_full_status') is True, output
    assert checks.get('a.commit.installed_epoch') is True, (
        'Client B\'s begin/chunk/commit attempts must leave Client A\'s staged bytes and '
        'sha256 untouched, so A\'s commit still installs the real bundle\n' + output
    )


def test_socket_link_send_returns_false_on_sendto_error_and_short_write(socket_probe_binary):
    """W10-Astra1 R06: SocketLink::send() must report a lost datagram."""
    code, output, checks = run_socket(socket_probe_binary)
    assert code == 0, (
        'SocketLink::send() must propagate the sendto() outcome: -1 (error) and a short '
        'write are dropped datagrams and must return false, an exact write returns true\n'
        + output
    )
    assert checks.get('exact.returns_true') is True, output
    assert checks.get('sendto_error.returns_false') is True, output
    assert checks.get('short_write.returns_false') is True, output


def wire_client_id(client):
    """The client incarnation a broadcast reply must be bound to."""
    value = getattr(client, '_client_id', None)
    assert value not in (None, ''), 'NetNodeClient must own a distinct _client_id'
    return value.hex() if isinstance(value, bytes) else str(value)


@pytest.mark.asyncio
async def test_rotating_success_ack_adopts_the_new_session_for_the_next_mutation(make_client):
    """Use the ACK's rotated session even before a full status sample arrives."""
    client, api = await connected(make_client)
    client._client_ack = True  # The compact-ACK handshake binds replies to us.
    me = wire_client_id(client)
    client.sequence = 0
    topics = [{'key': 'member.a', 'commandable': False}]

    first = asyncio.create_task(client.install_member(1, 1, bytes(32), topics))
    sent = await api.sent.get()
    assert (sent['op'], sent['session'], sent['client']) == ('member', 'boot-a', me)

    # The device rotates the management session and answers under the new one.
    api.ack(sent['request'], result='ok', session=f'new-sess:{me}')
    acknowledged = await first
    assert acknowledged['result'] == 'ok'
    assert acknowledged['session'] == 'new-sess'

    # Immediately issue another mutation; no full status sample has arrived.
    second = asyncio.create_task(client.install_member(
        2, 1, bytes(32), [{'key': 'member.b', 'commandable': False}]))
    sent = await api.sent.get()
    assert sent['session'] == 'new-sess', (
        f'the second mutation replayed stale session {sent["session"]!r}; a rotating success '
        'ACK must adopt its new session before the next full status arrives'
    )
    api.ack(sent['request'], result='ok', session=f'new-sess:{me}')
    assert (await second)['result'] == 'ok'
