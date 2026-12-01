// flat_json.h on the host: what HA sends parses, anything outside the flat
// subset is refused, and the writer's output is valid JSON (checked by Python).
#include "components/edge_net/flat_json.h"
#include <cstdio>
#include <cstdlib>

using esphome::edge_net::FlatJson;
using esphome::edge_net::JsonWriter;

static void check(bool ok, const char *what) {
  if (!ok) {
    std::printf("FAIL %s\n", what);
    std::exit(1);
  }
}

int main() {
  FlatJson f;
  uint32_t n = 0;
  bool b = false;
  const std::string request = R"( {"schema": 2, "request": 4294967295, "op": "member", "topics": "1switch.a,0binary_sensor.b",
                    "value": false, "on": true} )";
  check(f.parse(request, 12), "accepts HA request");
  check(f.number("request", n) && n == 4294967295u, "uint32 max");
  check(f.text("op") && *f.text("op") == "member", "text");
  check(f.boolean("value", b) && !b && f.boolean("on", b) && b, "booleans");
  check(!f.text("schema") && !f.number("op", n) && !f.boolean("schema", b) && !f.text("missing"), "kinds are strict");
  const std::string empty = "{}";
  check(f.parse(empty, 1), "empty object");
  const char *bad[] = {
      "", "{", "[]", R"({"a":1,})", R"({"a":1 "b":2})", R"({"a":1,"a":2})", R"({"a":"x\"y"})", R"({"a":{"b":1}})",
      R"({"a":[1]})", R"({"a":-1})", R"({"a":1.5})", R"({"a":12345678901})", R"({"a":null})", R"({"a":1} x)",
      R"({"a":"unterminated})", R"({"a":tru})", R"({a:1})",
  };
  for (auto *json : bad) {
    const std::string text = json;
    check(!f.parse(text, 12), json);
  }
  const std::string overflow = R"({"a":4294967296})", three = R"({"a":1,"b":2,"c":3})";
  check(f.parse(overflow, 12) && !f.number("a", n), "uint32 overflow refused");
  check(!f.parse(three, 2), "field bound");

  std::string out;
  JsonWriter w(out);
  w.object().num("n", 18446744073709551615ull).num("z", 0).str("s", "q\"\\\n\x01").boolean("t", true);
  w.array("a").num(nullptr, 1).str(nullptr, "x").object().end_object().array().end_array().end_array();
  w.object("o").boolean("f", false).end_object().array("e").end_array().end_object();
  std::printf("%s\n", out.c_str());
  return 0;
}
