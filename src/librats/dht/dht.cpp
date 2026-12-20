#include "librats/dht/dht.h"
#include "librats/dht/node.h"
#include "librats/dht/udp_transport.h"
#include "librats/dht/persistence.h"
#include "librats/dht/bep42.h"
#include "librats/core/log.h"
#include "librats/core/network.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/loop_thread.hpp>
#include <degitx/sys/file.hpp>
#include <degitx/sys/random.hpp>

#include <atomic>
#include <future>
#include <shared_mutex>
#include <span>
#include <utility>

namespace librats {

namespace async = degitx::async;

namespace {
// How often the running node flushes its routing table to disk, so a crash loses at
// most this much of the warm contact set (matches the old maintenance-loop cadence).
constexpr std::chrono::minutes kAutosaveInterval{5};

// How often the node looks after its queries in flight, its lookups and its table.
constexpr std::chrono::seconds kTickInterval{1};

// Serialize a routing-table snapshot to `path`, creating the data dir first. Shared by
// the explicit save_routing_table() call and the periodic autosave. A failure is logged here:
// losing the warm set on restart should not go unnoticed.
bool write_routing_table(const std::string& path, const std::string& data_dir,
                         const NodeId& self, const std::vector<dht::NodeEntry>& contacts) {
    if (!data_dir.empty() && data_dir != ".")
        if (const Status made = degitx::sys::create_directories(data_dir); !made)
            DEGITX_LOG_WARN(kLogDht, "{}", made.error().message());
    if (auto saved = dht::save_routing_table(path, self, contacts); !saved) {
        DEGITX_LOG_WARN(kLogDht, "{}", saved.error().message());
        return false;
    }
    return true;
}

// Reads a saved table; no file is the quiet case, anything else unusable is logged.
bool read_routing_table(const std::string& path, NodeId& self,
                        std::vector<dht::NodeEntry>& contacts) {
    auto loaded = dht::load_routing_table(path, self, contacts);
    if (!loaded && loaded != Errc::not_found)
        DEGITX_LOG_WARN(kLogDht, "ignoring the saved table: {}", loaded.error().message());
    return static_cast<bool>(loaded);
}
}  // namespace

// ---------------------------------------------------------------------------
// The facade owns the engine (a loop with its thread, the socket and the node on it) and
// marshals every public call onto that thread, where the lock-free Node lives.
// ---------------------------------------------------------------------------
struct DhtClient::Impl {
    int           port = 0;
    std::string   bind_address;
    std::string   data_directory;
    std::string   seed_directory;   // another node's: its table's contacts, read at start
    AddressFamily family = AddressFamily::IPv4;
    bool          ipv6 = false;
    NodeId        self{};               // authoritative once the node exists; cached otherwise
    std::string   external_address;     // cached pre-start; node owns it once running
    std::atomic<bool> running{false};
    std::atomic<std::size_t> table_size{0};  // as the loop thread left it, 0 when not running

    // What start() makes and stop() destroys. Its thread has it to itself in between.
    struct Engine {
        std::unique_ptr<async::LoopThread> thread;
        std::unique_ptr<dht::UdpTransport> transport;
        std::unique_ptr<dht::Node>         node;
        async::Timer                       tick;
        async::Timer                       autosave;
    };
    std::unique_ptr<Engine> engine;
    std::atomic<const async::EventLoop*> loop{nullptr};  // the engine's

    /// Guards the *existence* of the engine above, which start()/stop() create and
    /// destroy while other threads are calling in. `running` alone cannot do that job: a
    /// caller that reads it as true can be descheduled and resume after stop() has already
    /// freed the engine, so the very next post() touches a dead object (and a getter
    /// blocked on its promise would never be woken). start()/stop() take it exclusively
    /// for the whole teardown; every public call takes it shared for its whole duration —
    /// via lock_lifetime(), never directly. Teardown therefore cannot begin while a call
    /// is in flight, which is what lets on_loop() below assume the loop thread is alive
    /// and will answer it.
    mutable std::shared_mutex lifetime;

    /// True when the caller is our own loop thread — see lock_lifetime(). Asks which loop
    /// runs on this thread, and compares it with a pointer stop() clears before the loop
    /// goes: nothing here is destroyed underneath a caller that has not taken `lifetime` yet.
    bool on_loop_thread() const {
        const async::EventLoop* const current = async::EventLoop::current();
        return current != nullptr && current == loop.load();
    }

    /// `lifetime` held shared for the caller's whole call — except on the loop thread,
    /// where it is deliberately *not* taken. A user callback runs there (peer discovery)
    /// and may legitimately call back into the facade; since stop() takes the lock
    /// exclusively and only then joins that very thread, waiting for it here would
    /// deadlock the two against each other forever. Skipping it is safe for exactly the
    /// same reason: if we are executing on the loop, the loop is alive, so stop() cannot
    /// have got past its join to what it destroys after it.
    std::shared_lock<std::shared_mutex> lock_lifetime() const {
        if (on_loop_thread()) return {};
        return std::shared_lock<std::shared_mutex>(lifetime);
    }

    // Run `f` on the loop thread. Callers hold `lifetime`, or are on that thread.
    void post(std::function<void()> f) {
        // Held by pointer: a std::function is more than the loop takes in place.
        engine->thread->loop().post(
            [this, task = std::make_unique<std::function<void()>>(std::move(f))] {
                (*task)();
                table_changed();
            });
    }

    // Run `f` on the loop thread and return its result (used by getters). Safe to block on
    // the promise: callers hold `lifetime` shared, so stop() cannot have started and the
    // loop thread is still there to run the task.
    template <class F>
    auto on_loop(F&& f) -> decltype(f()) {
        // Already on the loop: run it here. Posting would be waiting on ourselves, and
        // `f` touches the same lock-free Node the loop would have touched for us. Only
        // this round-trip path runs inline — the commands below stay post()s, so a
        // callback can never re-enter the Node from inside one of the Node's own
        // callbacks (cancel_lookup erasing the very traversal that is calling us).
        if (on_loop_thread()) return f();
        using R = decltype(f());
        std::promise<R> p;
        auto fut = p.get_future();
        post([&] { p.set_value(f()); });
        return fut.get();
    }

    // After whatever may have changed the table. Loop thread.
    void table_changed() { table_size.store(engine->node->routing_table().size()); }

    static dht::TimePoint now() { return std::chrono::steady_clock::now(); }
};

DhtClient::DhtClient(int port, const std::string& bind_address,
                     const std::string& data_directory, AddressFamily address_family)
    : impl_(std::make_unique<Impl>()) {
    impl_->port = port;
    impl_->bind_address = bind_address;
    impl_->data_directory = data_directory;
    impl_->family = address_family;
    impl_->ipv6 = (address_family == AddressFamily::IPv6);

    degitx::sys::secure_random(std::as_writable_bytes(std::span{impl_->self}));

    DEGITX_LOG_DEBUG(kLogDht, "client created ({}, port {}, data_dir '{}')",
                     (impl_->ipv6 ? "IPv6" : "IPv4"), impl_->port, impl_->data_directory);
}

DhtClient::~DhtClient() { stop(); }

Status DhtClient::start() {
    std::unique_lock<std::shared_mutex> lock(impl_->lifetime);
    if (impl_->running.load()) return {};

    auto engine = std::make_unique<Impl::Engine>();
    auto thread = async::LoopThread::create({.name = impl_->ipv6 ? "rats-dht6" : "rats-dht"});
    if (!thread) return std::move(thread).error();
    engine->thread = std::move(*thread);

    auto transport = dht::UdpTransport::open(engine->thread->loop(), impl_->port,
                                             impl_->bind_address, impl_->family);
    if (!transport)
        return std::move(transport).error().with_context(
            "opening the {} UDP socket on port {}", impl_->ipv6 ? "IPv6" : "IPv4", impl_->port);
    engine->transport = std::move(*transport);

    // Restore our identity + a warm contact set if we've run here before. Only when a
    // data dir is configured: without one nothing is persisted (stop() saves under the
    // same condition), and since the file name is no longer port-unique, blindly loading
    // a cwd file would cross-contaminate unrelated ephemeral nodes sharing a directory.
    std::vector<dht::NodeEntry> contacts;
    if (!impl_->data_directory.empty()) {
        NodeId loaded = impl_->self;
        if (read_routing_table(routing_table_file_path(), loaded, contacts)) {
            impl_->self = loaded;
            DEGITX_LOG_INFO(kLogDht, "restored identity {} and {} contact(s) from disk",
                            dht::short_hex(impl_->self), contacts.size());
        }
    }
    // Another node's contacts besides: its id is its own, never taken.
    if (!impl_->seed_directory.empty() && impl_->seed_directory != impl_->data_directory) {
        NodeId theirs{};
        std::vector<dht::NodeEntry> seeds;
        if (read_routing_table(table_path(impl_->seed_directory, impl_->ipv6), theirs, seeds)) {
            DEGITX_LOG_INFO(kLogDht, "seeded with {} contact(s) of {}", seeds.size(),
                            impl_->seed_directory);
            contacts.insert(contacts.end(), seeds.begin(), seeds.end());
        }
    }

    engine->node = std::make_unique<dht::Node>(*engine->transport, impl_->self, impl_->ipv6);
    if (!contacts.empty()) engine->node->routing_table().load_contacts(contacts);

    if (Status receiving = engine->transport->receive([this](ByteView datagram, const Address& from) {
            impl_->engine->node->on_datagram(datagram, from, Impl::now());
            impl_->table_changed();
        });
        !receiving)
        return receiving;

    engine->tick = engine->thread->loop().add_timer(kTickInterval, [this] {
        impl_->engine->node->tick(Impl::now());
        impl_->table_changed();
        impl_->engine->tick.reset(kTickInterval);
    });

    // Periodically persist the warm contact set so a crash doesn't lose it (we otherwise
    // only save on a clean stop()). Only when a data dir is configured, to avoid littering
    // the CWD.
    if (!impl_->data_directory.empty() && impl_->data_directory != ".") {
        engine->autosave = engine->thread->loop().add_timer(kAutosaveInterval, [this] {
            const dht::Node& node = *impl_->engine->node;
            const auto snapshot = node.routing_table().good_contacts();
            if (write_routing_table(routing_table_file_path(), impl_->data_directory, node.self(),
                                    snapshot))
                DEGITX_LOG_DEBUG(kLogDht, "autosaved {} contact(s)", snapshot.size());
            impl_->engine->autosave.reset(kAutosaveInterval);
        });
    }

    // In place before the thread runs: what it runs finds the engine there.
    impl_->engine = std::move(engine);
    impl_->loop.store(&impl_->engine->thread->loop());
    impl_->table_changed();
    if (Status started = impl_->engine->thread->start(); !started) {
        impl_->loop.store(nullptr);
        impl_->table_size.store(0);
        impl_->engine.reset();
        return started;
    }
    impl_->port = impl_->engine->transport->port();  // the one it has, for the next start too
    impl_->running.store(true);
    DEGITX_LOG_INFO(kLogDht, "started, node {}, {} on port {}", dht::short_hex(impl_->self),
                    (impl_->ipv6 ? "IPv6" : "IPv4"), impl_->port);
    return {};
}

void DhtClient::stop() {
    // Exclusive for the whole teardown: no public call may be mid-flight while the engine
    // is destroyed, and none may start until it is done. See Impl::lifetime. This
    // one method still may not be called *from* the loop thread — it joins that thread,
    // so it would be waiting on itself no matter how the lock behaved.
    std::unique_lock<std::shared_mutex> lock(impl_->lifetime);
    if (!impl_->running.exchange(false)) return;
    DEGITX_LOG_INFO(kLogDht, "stopping");
    Impl::Engine& engine = *impl_->engine;
    if (const Status ended = engine.thread->stop(); !ended)  // joins the loop thread first
        DEGITX_LOG_WARN(kLogDht, "{}", ended.error().message());

    // Single-threaded again: persist (only when a data dir is configured, to avoid
    // littering) directly from the idle node. Written inline rather than through
    // save_routing_table(), which would take `lifetime` a second time and deadlock.
    impl_->self = engine.node->self();  // BEP 42 may have given it another
    if (!impl_->data_directory.empty()) {
        const auto contacts = engine.node->routing_table().good_contacts();
        if (write_routing_table(routing_table_file_path(), impl_->data_directory, impl_->self,
                                contacts))
            DEGITX_LOG_INFO(kLogDht, "saved {} contact(s) to disk", contacts.size());
    }

    impl_->loop.store(nullptr);
    impl_->table_size.store(0);
    impl_->engine.reset();
    DEGITX_LOG_INFO(kLogDht, "stopped");
}

void DhtClient::shutdown_immediate() { stop(); }

bool DhtClient::is_running() const { return impl_->running.load(); }

uint16_t DhtClient::get_port() const {
    const auto lock = impl_->lock_lifetime();
    return impl_->engine ? impl_->engine->transport->port() : 0;
}

bool DhtClient::bootstrap(const std::vector<HostAddress>& bootstrap_nodes) {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) {
        DEGITX_LOG_WARN(kLogDht, "bootstrap ignored — client not running");
        return false;
    }
    // Resolve hostnames (and filter by family) before the seeds reach the engine: it
    // matches a reply's source address verbatim against the address it queried, so a
    // seed left as a hostname would have every reply dropped as a spoof. Resolution can
    // block, so do it here on the caller's thread, not on the DHT loop.
    auto resolved = resolve_bootstrap_nodes(bootstrap_nodes, impl_->ipv6);
    if (resolved.empty()) {
        DEGITX_LOG_WARN(kLogDht, "bootstrap failed — no usable {} node(s) among {} seed(s)",
                        (impl_->ipv6 ? "IPv6" : "IPv4"), bootstrap_nodes.size());
        return false;  // nothing usable for our family
    }
    DEGITX_LOG_INFO(kLogDht, "bootstrapping via {} seed(s)", resolved.size());
    impl_->post([this, resolved] {
        impl_->engine->node->set_bootstrap_nodes(resolved);  // reused by spider reseed
        impl_->engine->node->bootstrap(resolved, Impl::now());
    });
    return true;
}

bool DhtClient::find_peers(const InfoHash& info_hash, PeerDiscoveryCallback callback) {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return false;
    // A user callback runs on the loop thread, so a throw would take the whole DHT
    // down — isolate it here.
    auto safe = [](PeerDiscoveryCallback cb, const std::vector<Address>& p, const InfoHash& h) {
        if (!cb) return;
        try { cb(p, h); } catch (...) {}
    };
    impl_->post([this, info_hash, callback, safe] {
        // Dedup: callers (dht_discovery / bt_client) re-issue find_peers on a refresh
        // timer that fires far faster than a lookup completes (~25s in the wild), so
        // without this they pile up into many concurrent identical traversals hammering
        // the same nodes. If a search for this hash is already running, drop the
        // duplicate — the in-flight lookup keeps delivering peers to its subscriber.
        if (impl_->engine->node->lookup_active(info_hash, /*announce=*/false)) {
            DEGITX_LOG_DEBUG(kLogDht, "find_peers {} skipped — search already active",
                             dht::short_hex(info_hash));
            return;
        }
        impl_->engine->node->find_peers(
            info_hash,
            [callback, info_hash, safe](const std::vector<Address>& p) { safe(callback, p, info_hash); },
            [callback, info_hash, safe](const std::vector<Address>& all) { safe(callback, all, info_hash); },
            Impl::now());
    });
    return true;
}

bool DhtClient::announce_peer(const InfoHash& info_hash, uint16_t port, PeerDiscoveryCallback callback) {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return false;
    const uint16_t dht_port = impl_->engine->transport->port();
    const uint16_t announce_port = port == 0 ? dht_port : port;
    const bool implied = (announce_port == dht_port);
    // A user callback runs on the loop thread, so a throw would take the whole DHT down —
    // isolate it (same guard as find_peers).
    auto safe = [](PeerDiscoveryCallback cb, const std::vector<Address>& p, const InfoHash& h) {
        if (!cb) return;
        try { cb(p, h); } catch (...) {}
    };
    impl_->post([this, info_hash, announce_port, implied, callback, safe] {
        // Dedup, same rationale as find_peers: don't stack a second announce traversal
        // for a hash that's still announcing (one announce ran ~28s in the wild).
        if (impl_->engine->node->lookup_active(info_hash, /*announce=*/true)) {
            DEGITX_LOG_DEBUG(kLogDht, "announce {} skipped — announce already active",
                             dht::short_hex(info_hash));
            return;
        }
        impl_->engine->node->announce_peer(
            info_hash, announce_port, implied,
            // Peers stream in as the announce traversal discovers them, then once more in
            // full on completion — so a caller that announces also gets peer discovery for
            // free, with no separate find_peers needed.
            [callback, info_hash, safe](const std::vector<Address>& p) { safe(callback, p, info_hash); },
            [callback, info_hash, safe](const std::vector<Address>& all) { safe(callback, all, info_hash); },
            Impl::now());
    });
    return true;
}

void DhtClient::cancel_search(const InfoHash& info_hash) {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return;
    impl_->post([this, info_hash] { impl_->engine->node->cancel_lookup(info_hash); });
}

NodeId DhtClient::get_node_id() const {
    const auto lock = impl_->lock_lifetime();
    if (impl_->running.load()) return impl_->on_loop([this] { return impl_->engine->node->self(); });
    return impl_->self;
}

void DhtClient::set_external_ip(const std::string& ip_str) {
    const auto lock = impl_->lock_lifetime();
    // STUN and the public API hand us a textual IP — parse once here, then the engine
    // works purely in numeric IpAddress terms (no repeated re-parsing per BEP 42 step).
    const auto ip = IpAddress::parse(ip_str);
    if (!ip) return;

    if (impl_->running.load()) {
        impl_->post([this, addr = *ip] { impl_->engine->node->set_external_ip(addr); });
        return;
    }
    // Before start: apply BEP 42 to the cached identity so get_node_id() reflects it
    // and the node adopts it at start.
    if (!ip->is_public()) return;
    if (ip->is_v6() != impl_->ipv6) return;
    impl_->external_address = ip_str;
    if (dht::verify_node_id_for_ip(impl_->self, *ip)) return;
    impl_->self = dht::generate_node_id_from_ip(*ip);
    DEGITX_LOG_INFO(kLogDht, "external IP {} set before start, node id → {}", ip_str,
                    dht::short_hex(impl_->self));
}

std::string DhtClient::get_external_address() const {
    const auto lock = impl_->lock_lifetime();
    if (impl_->running.load())
        return impl_->on_loop([this] {
            const auto& address = impl_->engine->node->external_address();
            return address ? address->to_string() : std::string();
        });
    return impl_->external_address;
}

bool DhtClient::verify_node_id_for_ip(const NodeId& id, const std::string& ip) {
    return dht::verify_node_id_for_ip(id, ip);
}

std::vector<HostAddress> DhtClient::get_default_bootstrap_nodes() {
    return dht::Node::default_bootstrap_nodes();
}

size_t DhtClient::get_routing_table_size() const {
    return impl_->table_size.load();
}

bool DhtClient::is_search_active(const InfoHash& info_hash) const {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return false;
    return impl_->on_loop([this, info_hash] { return impl_->engine->node->lookup_active(info_hash, false); });
}

bool DhtClient::is_announce_active(const InfoHash& info_hash) const {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return false;
    return impl_->on_loop([this, info_hash] { return impl_->engine->node->lookup_active(info_hash, true); });
}

size_t DhtClient::get_active_searches_count() const {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return 0;
    return impl_->on_loop([this] { return impl_->engine->node->lookup_count(false); });
}

size_t DhtClient::get_active_announces_count() const {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return 0;
    return impl_->on_loop([this] { return impl_->engine->node->lookup_count(true); });
}

AddressFamily DhtClient::address_family() const { return impl_->family; }
bool DhtClient::is_ipv6() const { return impl_->ipv6; }

std::string DhtClient::table_path(const std::string& directory, bool ipv6) {
    // One routing-table file per data dir (plus the IPv6 variant). The name is
    // deliberately port-independent: an ephemeral (port 0) node binds a different port
    // each run, so a port in the name would mean it never finds its own saved identity
    // + warm set on restart.
    const char* suffix = ipv6 ? "_v6" : "";
    const std::string name = std::string("dht_routing") + suffix + ".json";
    if (!directory.empty() && directory != ".") return directory + "/" + name;
    return name;
}

std::string DhtClient::routing_table_file_path() const {
    return table_path(impl_->data_directory, impl_->ipv6);
}

bool DhtClient::save_routing_table() {
    const auto lock = impl_->lock_lifetime();
    NodeId self = impl_->self;
    std::vector<dht::NodeEntry> contacts;
    if (impl_->running.load()) {
        auto snap = impl_->on_loop([this] {
            const dht::Node& node = *impl_->engine->node;
            return std::make_pair(node.self(), node.routing_table().good_contacts());
        });
        self = snap.first;
        contacts = std::move(snap.second);
    }
    return write_routing_table(routing_table_file_path(), impl_->data_directory, self, contacts);
}

bool DhtClient::load_routing_table() {
    const auto lock = impl_->lock_lifetime();
    NodeId loaded = impl_->self;
    std::vector<dht::NodeEntry> contacts;
    if (!read_routing_table(routing_table_file_path(), loaded, contacts)) return false;
    impl_->self = loaded;
    if (impl_->running.load())
        impl_->on_loop([this, &contacts] { impl_->engine->node->routing_table().load_contacts(contacts); return 0; });
    DEGITX_LOG_DEBUG(kLogDht, "loaded {} contact(s) from disk", contacts.size());
    return true;
}

void DhtClient::set_data_directory(const std::string& directory) { impl_->data_directory = directory; }
void DhtClient::set_seed_directory(const std::string& directory) { impl_->seed_directory = directory; }

#ifdef RATS_DHT_SPIDER
void DhtClient::set_spider_mode(bool enable) {
    const auto lock = impl_->lock_lifetime();
    if (impl_->running.load()) impl_->engine->node->set_spider_mode(enable);  // atomic flag, loop-safe
}
bool DhtClient::is_spider_mode() const {
    const auto lock = impl_->lock_lifetime();
    return impl_->running.load() && impl_->engine->node->is_spider_mode();  // atomic read, loop-safe
}
void DhtClient::set_spider_announce_callback(SpiderAnnounceCallback callback) {
    const auto lock = impl_->lock_lifetime();
    if (impl_->running.load())
        impl_->post([this, callback]() mutable { impl_->engine->node->set_spider_announce_callback(std::move(callback)); });
}
void DhtClient::set_spider_ignore(bool ignore) {
    const auto lock = impl_->lock_lifetime();
    if (impl_->running.load()) impl_->engine->node->set_spider_ignore(ignore);  // atomic
}
bool DhtClient::is_spider_ignoring() const {
    const auto lock = impl_->lock_lifetime();
    return impl_->running.load() && impl_->engine->node->is_spider_ignoring();
}
void DhtClient::spider_walk() {
    const auto lock = impl_->lock_lifetime();
    if (impl_->running.load()) impl_->post([this] { impl_->engine->node->spider_walk(Impl::now()); });
}
size_t DhtClient::get_spider_pool_size() const {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return 0;
    return impl_->on_loop([this] { return impl_->engine->node->spider_pool_size(); });
}
size_t DhtClient::get_spider_visited_count() const {
    const auto lock = impl_->lock_lifetime();
    if (!impl_->running.load()) return 0;
    return impl_->on_loop([this] { return impl_->engine->node->spider_visited_count(); });
}
void DhtClient::clear_spider_state() {
    const auto lock = impl_->lock_lifetime();
    if (impl_->running.load()) impl_->post([this] { impl_->engine->node->clear_spider_state(); });
}
#endif // RATS_DHT_SPIDER

std::vector<Address> resolve_bootstrap_nodes(const std::vector<HostAddress>& nodes, bool ipv6) {
    std::vector<Address> out;
    out.reserve(nodes.size());
    for (const auto& n : nodes) {
        if (n.host.empty() || n.port == 0) continue;

        // Only in our family (A for IPv4, AAAA for IPv6), a literal included. Without an
        // address there a seed is dropped, rather than feed the engine one it cannot match.
        const auto ip = resolve_host(n.host, {ipv6 ? IpFamily::v6 : IpFamily::v4});
        if (ip) out.push_back(Address{*ip, n.port});
    }
    return out;
}

// ---- node id -> hex (for logging) ------------------------------------------
std::string node_id_to_hex(const NodeId& id) { return dht::to_hex(id); }

} // namespace librats
