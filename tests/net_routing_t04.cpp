// T04: real signed DB + encrypted Node regressions. No mocked crypto/forwarding.
#include <functional>
#include <tuple>
#define main original_net_sim_main
#include "net_sim.cpp"
#undef main

struct RoutingGraph {
  Sim sim;
  CertTable certs;
  LsaDb db;
  std::vector<Lsa> lsas;
  explicit RoutingGraph(size_t n) {
    for (size_t i = 0; i < n; ++i) {
      NodeId id = NodeId(i + 1);
      sim.add(id, {scope(1, LinkType::IP, 508, 1)}, {});
      Lsa l; l.node = id; l.boot = 1; l.counter = 1; l.relay = true;
      lsas.push_back(l);
      CHECK(certs.accept(sim.crypto, sim.anchor, sim.sign_cert(id, ROLE_RELAY, 1, sim.at(id).public_key())) == Accept::NEW);
    }
  }
  void arc(size_t a, size_t b, uint8_t s = 1, uint8_t cost = 1) {
    auto &l = lsas.at(a - 1);
    auto it = std::find_if(l.scopes.begin(), l.scopes.end(), [&](const auto &v) { return v.config.scope == s; });
    if (it == l.scopes.end()) { l.scopes.push_back({scope(s, LinkType::IP, 508, cost), {}}); it = l.scopes.end() - 1; }
    it->config.cost = cost;
    it->neighbours.push_back(NodeId(b));
    std::sort(it->neighbours.begin(), it->neighbours.end());
  }
  void edge(size_t a, size_t b, uint8_t s = 1, uint8_t cost = 1) { arc(a,b,s,cost); arc(b,a,s,cost); }
  void sign(Lsa &l) {
    auto &record = sim.nodes.at(l.node)->store.records.at("identity");
    PrivateKey key{}; std::copy_n(record.begin()+4, PRIVATE_KEY, key.begin());
    std::vector<uint8_t> body; CHECK(encode_lsa_body(l, body));
    CHECK(sim.crypto.sign(key, body.data(), body.size(), l.signature));
  }
  void sign_all(bool reverse = false) {
    db.clear();
    for (size_t j = 0; j < lsas.size(); ++j) {
      size_t i = reverse ? lsas.size()-1-j : j;
      auto &l = lsas[i];
      if (l.scopes.empty()) l.scopes.push_back({scope(1, LinkType::IP, 508, 1), {}});
      sign(l);
      CHECK(db.accept(sim.crypto, certs, l, 1000) == Accept::NEW);
    }
  }
};

static void shortcut() {
  for (uint8_t cost : {2,20,100}) {
    RoutingGraph g(10);
    for (size_t i=1;i<10;++i) g.edge(i,i+1);
    g.edge(1,9,2,cost); g.sign_all();
    for (size_t src : {size_t(1),size_t(10)}) {
      auto routes=compute_routes(g.lsas[src-1],g.db,nullptr,&g.certs);
      auto *r=find_route(routes,NodeId(src==1?10:1));
      CHECK(r && r->cost==uint32_t(cost+1) && r->hops==2 && r->next==9);
      CHECK(r->scope==(src==1?2:1));
    }
  }
  std::puts("PASS shortcut signed reverse varied costs");
}

// The independent reference enumerates simple paths, not DP/Dijkstra labels.
// Positive edge costs imply a cheapest bounded walk is simple.
static std::vector<Route> oracle(const RoutingGraph &g, size_t source, uint8_t budget) {
  std::vector<Route> best(g.lsas.size());
  std::vector<bool> visited(g.lsas.size());
  std::function<void(size_t,uint32_t,uint8_t,NodeId,uint8_t)> visit;
  visit = [&](size_t u,uint32_t cost,uint8_t hops,NodeId next,uint8_t first_scope) {
    if (hops) {
      Route r{NodeId(u+1),next,first_scope,cost,hops}; auto &b=best[u];
      if (!b.destination || std::tie(r.cost,r.hops,r.next,r.scope)<std::tie(b.cost,b.hops,b.next,b.scope)) b=r;
    }
    if (hops==budget || (u!=source && !g.lsas[u].relay)) return;
    visited[u]=true;
    for (const auto &s:g.lsas[u].scopes) for (NodeId v:s.neighbours) {
      if (visited[v-1]) continue;
      for (const auto &back:g.lsas[v-1].scopes) if (back.config.scope==s.config.scope &&
          std::find(back.neighbours.begin(),back.neighbours.end(),NodeId(u+1))!=back.neighbours.end())
        visit(v-1,cost+std::max(s.config.cost,back.config.cost),uint8_t(hops+1),hops?next:v,hops?first_scope:s.config.scope);
    }
    visited[u]=false;
  };
  visit(source,0,0,0,0); return best;
}

static void bounded_oracle() {
#ifdef T04_BUDGET_API
  std::mt19937 random(0x704);
  size_t comparisons=0;
  for (size_t trial=0;trial<64;++trial) {
    RoutingGraph g(6);
    for (size_t u=1;u<=6;++u) for (size_t v=u+1;v<=6;++v) {
      for (uint8_t s : {1,2}) if (random()%4==0) {
        g.arc(u,v,s,uint8_t(1+random()%100));
        if (random()%5) g.arc(v,u,s,uint8_t(1+random()%100));
      }
    }
    g.lsas[trial%6].relay=false;
    g.sign_all(trial%2);
    for (size_t src=0;src<6;++src) for (uint8_t budget=0;budget<=MAX_HOPS;++budget) {
      auto expected=oracle(g,src,budget);
      auto actual=compute_routes(g.lsas[src],g.db,&g.lsas[(src+1)%6],&g.certs,budget);
      for (size_t d=0;d<6;++d) if (d!=src) {
        auto *r=find_route(actual,NodeId(d+1)); auto &e=expected[d];
        CHECK(bool(r)==bool(e.destination));
        if (r) CHECK(std::tie(r->cost,r->hops,r->next,r->scope)==std::tie(e.cost,e.hops,e.next,e.scope));
        ++comparisons;
      }
    }
  }
  std::printf("PASS oracle %zu tuple comparisons seed0x704 budgets0..8\n",comparisons);
#else
  (void)oracle;
  CHECK(false);  // Enabled after baseline failure capture; no production API shim.
#endif
}

// Physical graph:1--2--3--...--10(scope1,cost1), plus2--10(scope2,cost20).
// Source1 has a feasible cost21/two-edge route. Relay2's unconstrained optimum
// is eight cheap edges, but it receives TTL8 and must choose with budget7.
static bool physical(const Datagram &d,NodeId to) {
  return d.scope==2 ? ((d.from==2&&to==10)||(d.from==10&&to==2)) :
    (int(d.from)-int(to)==1 || int(to)-int(d.from)==1);
}
struct RoutedHop { NodeId from,to,origin,destination; uint8_t ttl,type; };
static void routing_run(Sim &sim,uint64_t ms,bool warm=false,std::vector<RoutedHop> *trace=nullptr) {
  for(uint64_t t=0;t<ms;t+=10) {
    sim.clock+=10;
    while(!sim.air.empty() && sim.air.front().at<=sim.clock) {
      auto d=std::move(sim.air.front()); sim.air.pop_front();
      for(auto id:sim.segments[d.scope]) {
        if(id==d.from || (!warm&&!physical(d,id))) continue;
        if(valid_node(d.to)&&d.to!=BROADCAST&&d.to!=id) continue;
        if(trace && d.data.size()>16 && !d.data[4] &&
           (d.data[8]==uint8_t(PacketType::SECURE)||d.data[8]==uint8_t(PacketType::PUB)))
          trace->push_back({d.from,id,d.data[10],d.data[11],d.data[9],d.data[8]});
        sim.at(id).receive(d.scope,d.data.data(),d.data.size());
      }
    }
    for(auto &[_,n]:sim.nodes) n->node.loop();
  }
}
static void delivery(bool multicast) {
  Sim sim;
  for(NodeId id=1;id<=10;++id) {
    Vec<ScopeConfig> scopes{scope(1,LinkType::IP,508,1)};
    if(id==2||id==10) scopes.push_back(scope(2,LinkType::IP,508,20));
    sim.add(id,scopes,id==1?Vec<TopicConfig>{topic(1,"binary_sensor.wall_switch")}:
       id==10?Vec<TopicConfig>{topic(2,"light.bulb_a",true),topic(3,"light.bulb_b",true)}:Vec<TopicConfig>{});
  }
  sim.at(1).set_local(1,"off"); sim.at(10).set_local(2,"off");sim.at(10).set_local(3,"off");
  routing_run(sim,30000,true);
  auto r=rule("switch-on","switch_on",{NodeId(multicast?10:1)},
    {trig("press","binary_sensor.wall_switch","on")},
    {sym("binary_sensor.wall_switch",1,1,ACCESS_READ),sym("light.bulb_a",10,2,ACCESS_COMMAND),sym("light.bulb_b",10,3,ACCESS_COMMAND)});
  Vec<RuleSpec> rules{r};
  if(multicast) rules.push_back(rule("switch-off","switch_off",{9},
    {trig("release","binary_sensor.wall_switch","off")},
    {sym("binary_sensor.wall_switch",1,1,ACCESS_READ),sym("light.bulb_a",10,2,ACCESS_COMMAND),sym("light.bulb_b",10,3,ACCESS_COMMAND)}));
  auto bundle=sim.bundle(1,rules);
  for(auto &[_,n]:sim.nodes) CHECK(n->node.install_bundle(bundle)==Install::OK);
  routing_run(sim,30000,true);
  CHECK(armed(sim,multicast?10:1,"switch-on"));
  routing_run(sim,20000);
  for(auto &[id,n]:sim.nodes) {
    CHECK(elected(sim,id,"switch-on")==NodeId(multicast?10:1));
    CHECK(n->node.keepers()==std::vector<NodeId>({1,2,3}));
    if(multicast) CHECK(elected(sim,id,"switch-off")==9);
  }
  if(multicast) CHECK(sim.at(1).subscribers(1)==std::vector<NodeId>({9,10}));
  auto *src=find_route(sim.at(1).routes(),10); auto *suffix=find_route(sim.at(2).routes(),10);
  CHECK(src&&src->cost==21&&src->hops==2&&suffix&&suffix->hops==8&&suffix->cost==8);
  CHECK(armed(sim,multicast?10:1,"switch-on"));
  sim.at(1).set_local(1,"on");
  std::vector<RoutedHop> trace;
  routing_run(sim,1000,false,&trace);
  bool shortcut_used=false;
  for(auto h:trace) if(h.origin==1 && h.from==2 && h.to==10 &&
       h.type==uint8_t(multicast?PacketType::PUB:PacketType::SECURE)) {
    CHECK(h.ttl==7); shortcut_used=true;
  }
  CHECK(shortcut_used);
  if(multicast) {
    bool branch=false,endpoint=false;
    for(auto h:trace) if(h.origin==1&&h.type==uint8_t(PacketType::PUB)) {
      if(h.from==2&&h.to==3) {CHECK(h.ttl==7);branch=true;}
      if(h.to==9) {CHECK(h.ttl==1);endpoint=true;}
    }
    CHECK(branch&&endpoint);
  }
  CHECK(local(sim,10,2)=="on" && local(sim,10,3)=="on");
  CHECK(!sim.nodes.at(10)->platform.commands.empty());
  std::printf("PASS encrypted %s remaining-budget delivery + election agreement\n",multicast?"multicast PUB":"unicast CMD");
}

static void boundary_delivery(bool multicast,size_t edges) {
  Sim sim; NodeId end=NodeId(edges+1);
  for(NodeId id=1;id<=end;++id) sim.add(id,{scope(1,LinkType::IP,508,1)},
    id==1?Vec<TopicConfig>{topic(1,"binary_sensor.wall_switch")}:
    id==end?Vec<TopicConfig>{topic(2,"light.bulb_a",true),topic(3,"light.bulb_b",true)}:Vec<TopicConfig>{});
  sim.at(1).set_local(1,"off");sim.at(end).set_local(2,"off");sim.at(end).set_local(3,"off");
  routing_run(sim,30000,true);
  auto r=rule("switch-on","switch_on",{multicast?end:NodeId(1)},
    {trig("press","binary_sensor.wall_switch","on")},
    {sym("binary_sensor.wall_switch",1,1,ACCESS_READ),sym("light.bulb_a",end,2,ACCESS_COMMAND),sym("light.bulb_b",end,3,ACCESS_COMMAND)});
  auto bundle=sim.bundle(1,{r});for(auto &[_,n]:sim.nodes) CHECK(n->node.install_bundle(bundle)==Install::OK);
  routing_run(sim,30000,true);CHECK(armed(sim,multicast?end:1,"switch-on"));
  routing_run(sim,20000);
  auto *route=find_route(sim.at(1).routes(),end);CHECK(bool(route)==(edges<=MAX_HOPS));
  if(route) CHECK(route->hops==edges);
  sim.at(1).set_local(1,"on");std::vector<RoutedHop> trace;
  routing_run(sim,1000,false,&trace);
  bool arrived=false;
  for(auto h:trace) if(h.origin==1&&h.type==uint8_t(multicast?PacketType::PUB:PacketType::SECURE)) {
    CHECK(h.ttl==MAX_HOPS-(h.from-1)); // No per-relay budget reset, including floods.
    if(h.to==end) {CHECK(h.ttl==1);arrived=true;}
  }
  CHECK(arrived==(edges==MAX_HOPS));
  CHECK((local(sim,end,2)=="on"&&local(sim,end,3)=="on")==arrived);
  std::printf("PASS encrypted %s %zu-edge TTL boundary arrived%d\n",multicast?"multicast":"unicast",edges,int(arrived));
}

static void controls() {
#ifdef T04_BUDGET_API
  {
    RoutingGraph g(10);for(size_t i=1;i<10;++i) g.edge(i,i+1,1,100);g.sign_all();
    auto routes=compute_routes(g.lsas[0],g.db,nullptr,&g.certs);
    auto *r=find_route(routes,9);CHECK(r&&r->cost==800&&r->hops==8&&!find_route(routes,10));
    CHECK(compute_routes(g.lsas[0],g.db,nullptr,&g.certs,0).empty());
    auto capped=compute_routes(g.lsas[0],g.db,nullptr,&g.certs,255);
    CHECK(find_route(capped,9)&&!find_route(capped,10));
  }
  {
    RoutingGraph g(4);g.edge(1,2,2,2);g.edge(1,3,2,2);g.edge(2,4,2,2);g.edge(3,4,2,2);
    g.edge(1,2,1,2);g.edge(2,4,1,2);g.sign_all();
    for(bool reverse:{false,true}) {
      g.sign_all(reverse);
      auto routes=compute_routes(g.lsas[0],g.db,&g.lsas[2],&g.certs);
      auto *r=find_route(routes,4);CHECK(r&&r->next==2&&r->scope==1&&r->cost==4&&r->hops==2);
      std::reverse(g.lsas[0].scopes.begin(),g.lsas[0].scopes.end());
    }
    // Equal cost shorter hops beat lower next-ID; cost still beats hops.
    g.edge(1,4,3,5);g.sign_all();auto a=compute_routes(g.lsas[0],g.db,nullptr,&g.certs);
    CHECK(find_route(a,4)->hops==2&&find_route(a,4)->cost==4);
    g.lsas[0].scopes.back().config.cost=4;g.lsas[3].scopes.back().config.cost=4;
    g.sign_all();a=compute_routes(g.lsas[0],g.db,nullptr,&g.certs);
    CHECK(find_route(a,4)->hops==1&&find_route(a,4)->scope==3);
  }
  {
    RoutingGraph g(4);g.edge(1,2);g.edge(2,3);g.arc(3,4,2);g.arc(4,3,3);g.sign_all();
    auto routes=compute_routes(g.lsas[0],g.db,nullptr,&g.certs);CHECK(find_route(routes,3)&&!find_route(routes,4));
    auto withdrawn=g.sim.sign_cert(2,0,2,g.sim.at(2).public_key());
    CHECK(g.certs.accept(g.sim.crypto,g.sim.anchor,withdrawn)==Accept::NEW);
    routes=compute_routes(g.lsas[0],g.db,nullptr,&g.certs);CHECK(!find_route(routes,2)&&!find_route(routes,3));
    // Genuine leaf endpoint and source, never transit (fresh current-key signed LSA).
    g.lsas[1].relay=false;++g.lsas[1].counter;g.sign_all();
    routes=compute_routes(g.lsas[0],g.db,nullptr,&g.certs);CHECK(find_route(routes,2)&&!find_route(routes,3));
    routes=compute_routes(g.lsas[1],g.db,&g.lsas[0],&g.certs);CHECK(find_route(routes,1)&&find_route(routes,3));
    PrivateKey seed{};CHECK(g.sim.crypto.generate(seed));PublicKey key{};CHECK(g.sim.crypto.public_key(seed,key));
    CHECK(g.certs.accept(g.sim.crypto,g.sim.anchor,g.sim.sign_cert(2,ROLE_RELAY,3,key))==Accept::NEW);
    routes=compute_routes(g.lsas[0],g.db,nullptr,&g.certs);CHECK(!find_route(routes,2)&&!find_route(routes,3));
    // Inapplicable extra cannot transit even when it explicitly overrides the DB.
    routes=compute_routes(g.lsas[0],g.db,&g.lsas[1],&g.certs);CHECK(find_route(routes,2)&&!find_route(routes,3));
  }
  {
    RoutingGraph g(3);g.edge(1,2);g.edge(2,3);g.sign_all();
    auto source=g.lsas[0],extra=g.lsas[1];
    source.scopes[0].neighbours.clear();extra.scopes[0].neighbours={1};
    g.sign(source);g.sign(extra);
    CHECK(compute_routes(source,g.db,&g.lsas[1],&g.certs).empty());
    auto routes=compute_routes(g.lsas[0],g.db,&extra,&g.certs);
    CHECK(find_route(routes,2)&&!find_route(routes,3));
    // A one-sided adjacency cannot create a route, even within one scope.
    g.lsas[1].scopes[0].neighbours={3};g.sign_all();
    CHECK(compute_routes(g.lsas[0],g.db,nullptr,&g.certs).empty());
  }
  {
    RoutingGraph g(3);g.edge(1,2,255,100);g.edge(2,3,255,100);
    g.sim.add(253,{scope(255,LinkType::IP,508,100)},{});
    CHECK(g.certs.accept(g.sim.crypto,g.sim.anchor,g.sim.sign_cert(253,ROLE_RELAY,1,g.sim.at(253).public_key()))==Accept::NEW);
    g.lsas[0].node=253;
    auto &neighbours=g.lsas[1].scopes[0].neighbours;neighbours={3,253};g.sign_all();
    auto routes=compute_routes(g.lsas[0],g.db,nullptr,&g.certs);
    auto *r=find_route(routes,3);CHECK(r&&r->next==2&&r->scope==255&&r->cost==200&&r->hops==2);
  }
  {
    // DB32 is independent of distinct self+extra. Preserve all34 vertices when
    // optional cert filtering is absent, rather than imposing a hidden32 cap.
    RoutingGraph g(32);for(size_t i=1;i<32;++i) g.edge(i,i+1);g.arc(32,33,2);g.sign_all();
    Lsa self,extra;self.node=34;self.boot=1;self.relay=true;self.scopes.push_back({scope(2,LinkType::IP,508,1),{33}});
    extra.node=33;extra.boot=1;extra.relay=true;extra.scopes.push_back({scope(2,LinkType::IP,508,1),{32,34}});
    auto routes=compute_routes(self,g.db,&extra);CHECK(find_route(routes,26)&&find_route(routes,26)->hops==8);
    CHECK(!find_route(routes,25)&&find_route(routes,33)->hops==1);
  }
  std::puts("PASS controls exact8/9 cost800 caps34 ties scopes current cert leaf");
#else
  CHECK(false);
#endif
}

int main(int argc,char **argv) {
  CHECK(argc==3); image_dir=argv[1]; std::string mode=argv[2];
  if(mode=="shortcut") shortcut();
  else if(mode=="oracle") bounded_oracle();
  else if(mode=="unicast") delivery(false);
  else if(mode=="multicast") delivery(true);
  else if(mode=="controls") controls();
  else if(mode=="unicast8") boundary_delivery(false,8);
  else if(mode=="unicast9") boundary_delivery(false,9);
  else if(mode=="multicast8") boundary_delivery(true,8);
  else if(mode=="multicast9") boundary_delivery(true,9);
  else CHECK(false);
}
