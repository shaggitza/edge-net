#include "components/edge_native_core/native_run_record.h"
#include "components/edge_net/file_store.h"
#include <openssl/evp.h>
#include <cassert>
#include <iostream>

namespace n = esphome::edge_rules::native;
namespace storage = esphome::edge_net;
constexpr char RECORD_NAME[] = "runs";
n::RunDigest digest(const uint8_t *bytes, size_t size) {
  n::RunDigest hash{}; unsigned length = 0;
  assert(EVP_Digest(bytes, size, hash.data(), &length, EVP_sha256(), nullptr) == 1 && length == 32);
  return hash;
}
class Journal : public n::Ledger<> {
 public:
  n::RunRecord<> saved;
  storage::FileStore store;
  bool fail{false};
  explicit Journal(const std::string &directory) {
    store.set_directory(directory);
    saved.generation = 4; saved.image.fill('a');
  }
  bool restore() {
    std::vector<uint8_t> bytes;
    if (store.read(RECORD_NAME, bytes) != storage::StoreRead::OK ||
        !n::decode_runs(bytes.data(), bytes.size(), saved, digest)) return false;
    boot(saved.state); return !fault();
  }
 protected:
  bool persist(const Record &next) override {
    n::RunRecord<> candidate = saved; candidate.state = next;
    std::vector<uint8_t> bytes;
    if (fail || !n::encode_runs(candidate, bytes, digest) || !store.write(RECORD_NAME, bytes)) return false;
    std::vector<uint8_t> verified;
    if (store.read(RECORD_NAME, verified) != storage::StoreRead::OK || verified != bytes) return false;
    saved = candidate; return true;
  }
};
int main(int argc, char **argv) {
  assert(argc == 2);
  Journal journal(argv[1]);
  journal.boot({});
  assert(journal.bind(1, n::Mode::QUEUED, 3, true) == n::Result::OK);
  auto first = journal.begin(1, n::Producer::TRIGGER, 1, true, "motion-on");
  auto queued = journal.begin(1, n::Producer::TRIGGER, 2, true, "motion-off");
  auto manual = journal.begin(1, n::Producer::MANUAL, 1, true, "");
  assert(first.result == n::Result::STARTED && queued.result == n::Result::QUEUED && manual.result == n::Result::QUEUED);
  assert(journal.saved.state.runs[1].trigger[0] == 'm');
  assert(journal.begin(1, n::Producer::TRIGGER, 2, true, "changed").result == n::Result::CONFLICT);
  assert(journal.begin(1, n::Producer::TRIGGER, 2, false, "motion-off").replay); // Conditions may change after admission.
  n::Frame frame;
  assert(n::start_frame(journal, 1, queued, frame) && frame.trigger == "motion-off");
  assert(!n::start_frame(journal, 1, journal.begin(1, n::Producer::TRIGGER, 2, true, "motion-off"), frame));
  assert(journal.finish(1, first.run) == n::Result::OK);
  assert(frame.trigger == "motion-off" && journal.status(1, queued.run) == n::Result::OK);
  assert(journal.action(1, queued.run, 1) == n::Result::OK);
  assert(!n::start_frame(journal, 1, queued, frame)); // Cannot recreate a partly executed run at PC zero.
  assert(journal.restore());
  assert(journal.saved.generation == 4 && journal.saved.image[0] == 'a');
  assert(std::string(journal.saved.state.runs[1].trigger.data()) == "motion-off");
  assert(journal.status(1, queued.run) == n::Result::UNBOUND);
  assert(!n::start_frame(journal, 1, queued, frame)); // Reboot never resumes permissions.
  assert(journal.bind(1, n::Mode::QUEUED, 3, true) == n::Result::STALE);
  assert(journal.bind(2, n::Mode::QUEUED, 3, true) == n::Result::OK);
  auto request = journal.begin(2, n::Producer::TRIGGER, 1, true, std::string(255, 'x'));
  assert(request.result == n::Result::STARTED && journal.restore());
  assert(std::string(journal.saved.state.runs[0].trigger.data()) == std::string(255, 'x'));
  assert(journal.bind(3, n::Mode::QUEUED, 3, true) == n::Result::OK);
  assert(journal.begin(3, n::Producer::TRIGGER, 1, true, std::string(256, 'x')).result == n::Result::INVALID);
  assert(journal.begin(3, n::Producer::TRIGGER, 1, true, std::string("a\0b", 3)).result == n::Result::INVALID);
  journal.fail = true;
  assert(journal.begin(3, n::Producer::TRIGGER, 1, true, "never-ack").result == n::Result::STORAGE_FAILED);
  assert(journal.fault() && journal.status(3, 1) == n::Result::STORAGE_FAILED);
  journal.fail = false;
  assert(journal.restore() && journal.saved.state.allocated == 0);

  std::vector<uint8_t> valid;
  assert(n::encode_runs(journal.saved, valid, digest));
  n::RunRecord<> decoded;
  for (size_t length = 0; length < valid.size(); ++length)
    assert(!n::decode_runs(valid.data(), length, decoded, digest));
  for (size_t index = 0; index < valid.size(); ++index) {
    auto corrupt = valid; corrupt[index] ^= 1;
    assert(!n::decode_runs(corrupt.data(), corrupt.size(), decoded, digest));
  }
  // Even an intact/recomputed checksum cannot make malformed fields valid.
  for (size_t field : {size_t(62), size_t(65), size_t(74), size_t(104)}) {
    std::vector<uint8_t> forged;
    assert(n::encode_runs(journal.saved, forged, digest));
    forged[field] = field == 65 ? 2 : 255;
    auto checksum = digest(forged.data(), forged.size() - 32);
    std::copy(checksum.begin(), checksum.end(), forged.end() - 32);
    assert(!n::decode_runs(forged.data(), forged.size(), decoded, digest));
  }
  auto invalid = journal.saved;
  invalid.state.runs[0] = {1, 0, true, {}}; // Run above allocator.
  assert(!n::encode_runs(invalid, valid, digest));
  invalid = journal.saved; invalid.state.streams[0].sequence = 1; // Missing durable receipt.
  assert(!n::encode_runs(invalid, valid, digest));
  invalid = journal.saved; invalid.state.runs[0].trigger.fill('x');
  assert(!n::encode_runs(invalid, valid, digest));
  auto bad = journal.saved.state; bad.runs[0].trigger.fill('x');
  journal.boot(bad);
  assert(journal.fault() && journal.bind(4, n::Mode::SINGLE, 1, true) == n::Result::STORAGE_FAILED);
  std::cout << "PASS native trigger context atomicity, stable checked records, real file persistence, queued/manual identity and reboot fences\n";
}
