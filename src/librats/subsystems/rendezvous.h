#pragma once

/**
 * @file rendezvous.h
 * @brief A public node where peers that know one key meet: each is told of the
 *        others, at the endpoints their NATs map them to, all at the same moment.
 *
 * ── Why ─────────────────────────────────────────────────────────────────────
 * Two nodes behind NATs that know of each other only by a key (a call's link)
 * find each other in the DHT, but at endpoints they announced themselves, which
 * a NAT that maps the shared socket to another port for each destination never
 * keeps; and HolePunch and Relay need a peer both already hold, which two
 * strangers do not have. A node both reach — a public one, a `server` — is that
 * peer, and it sees each one's real endpoint: the address its UDP packets come
 * from, the NAT's mapping of its one shared socket.
 *
 * ── How ─────────────────────────────────────────────────────────────────────
 * A node that serves (`Config::serve`) says so to each peer as it connects
 * (Hello). A peer that has keys registers each with it (Register, a SHA-256 of
 * the key: the server learns no link) and is answered with the others
 * registered under it (Peers); those others are told of it in the same moment.
 * Each side then dials what it was told of over the shared socket, densely
 * (DialProfile::punch()), so the two dials cross as a punch's do — timed by the
 * server, half its round trip apart at most. One still not connected after
 * `punch_after` is behind a NAT no punch gets through, most likely (one that
 * maps the socket anew for each destination), and is handed to RelayService: a
 * circuit through the server (Relay's Serving puts it first), up in a round
 * trip, over which Relay has HolePunch try again, a direct link taking the
 * circuit's place unseen if one does. Without a Relay, HolePunchService.
 * A registration lasts while its connection does, or until the peer takes it
 * back (Unregister: a key left out of set_keys()); registering again, every
 * `refresh`, is answered again, so a peer not reached is tried again.
 *
 * A key may be watched instead (`Config::watched`, set_watched()): to know
 * whether anyone is there — a friend online — without meeting them, which a
 * registration would (and be met by every device under each of a hundred
 * keys). A watcher gives each server its whole list (Watch, replacing the
 * last) and is answered with how many are registered under each, itself not
 * counted (Watched); then told again of a key whenever that changes — a peer
 * registers, takes it back or is gone. No address, no introduction: whom it
 * meets it dials as it chooses (registering under the key, as a friend rung
 * is). Of several servers, a key's count is the most any of them tells; a
 * server lost counts no longer (on_watched() then says so). Servers that know
 * each other do not share watches: a key is watched where it is registered.
 *
 * A peer that moves — another network, a VPN switched on, a NAT that gave it
 * another port — keeps its connection to the server, which follows it there
 * (udp_connection.h, "Migration"), but not those to its peers behind NATs of
 * their own: they let in only what comes from where they sent, and it now
 * comes from somewhere else. The server, seeing it move, tells the others
 * under its keys where it is now and it where they are (Moved), and both
 * sides dial as they would on Peers, connected or not: each dial opens its
 * NAT to the other, so the old connection follows the move, or a new one
 * comes up beside it and takes over (Node's standby). One whose link still
 * goes unanswered `punch_after_move` on is handed to Relay as above. A server
 * sees a peer move only when it hears from it, so a peer whose link to another
 * goes dead speaks to its servers at once (registering again): if it is the
 * one that moved, they see it.
 *
 * Servers are dialed from `Config::servers` (host:port, resolved here) and kept:
 * one lost is dialed again within 5 s, one not reached after 5 s and doubling up
 * to a minute, and each at once when the host's network changed. One of those
 * is known for a server as it connects, before its Hello — an application that
 * keeps servers apart from its peers (a call's members) asks is_server() in its
 * own connected handler, whichever runs first. A node learns of a server any other way as well — a
 * peer exchange naming it — by its Hello, and says so (on_server_found()).
 *
 * Servers that know each other — met however they met, a DHT's key of their
 * own as a rule — say Hello to each other too, and a server tells each peer
 * the others it is connected to (Servers): as it says Hello, and again as it
 * answers a registration when one has come since. A node keeps them as it
 * likes (on_servers()).
 *
 * Of many servers a node knows — `Config::candidates`, as many as it was told
 * of — it meets at a few, `Config::choose`, and every node under the same key
 * must pick the same ones although their lists differ in part: the ones that
 * rank first by a hash of the key and each server's IP (rendezvous hashing,
 * choose()). Two nodes whose lists differ in fewer than `choose` servers each
 * share the first of the servers both know, so they meet. A server is one by
 * its IP — of two at one address, the first listed — so many ports of one
 * host weigh no more than one. They are resolved and picked as the node starts
 * — again and again while no name resolves, the host being offline — then
 * dialed and kept as Config::servers are.
 *
 * ── A network of servers ────────────────────────────────────────────────────
 * Servers given as `Config::network` are known by their peer ids, which the
 * handshake proves, whatever address they answer at; and they are one: a peer
 * registered with any of them is met by those registered with any other. Each
 * holds a connection to every other and tells it what is registered here
 * (Shared: ServerDirectory), all of it as they connect and each change after.
 * A server speaks for the peers connected to it alone, and is heard only if its
 * id is in the network. So a registration introduces the peer to those at every
 * server, each told by its own; a move is told to them; and a watched key counts
 * the peers under it everywhere, one at two servers once.
 *
 * A node that does not serve needs, then, any of them: it dials them all, keeps
 * the `nearest` that connect first — the race is the measure of near — and
 * closes the rest; one lost has the others dialed at once. Of a peer told of it
 * is told too which servers that peer is at (At). Two that no dial joins need a
 * server both are at to be relayed through, so one still not connected half way
 * to `punch_after` has its servers joined, if this node is at none of them —
 * with `Config::share_a_server`, at once, whether it is reached or not: what is
 * forwarded for several (an application's streams) needs one as well.
 *
 * Servers of Config::servers are apart from it: kept, all of them, and only
 * themselves.
 *
 * ── Wire format (MessageType::Rendezvous), big-endian ───────────────────────
 *   [u8 ver=1][u8 op]
 *     op=0 Hello    —                                          server → peer
 *     op=1 Register [32B key]                                  peer → server
 *     op=2 Peers    [u8 count] × { [32B id][u8 n] × { [u8 ip_len][ip][u16 port] } }
 *                                                              server → peer
 *     op=3 Moved    as Peers: dial them even if connected      server → peer
 *     op=4 Servers  [u8 count] × { [u8 ip_len][ip][u16 port] }  server → peer
 *     op=5 Watch    [u16 count] × [32B key]: the whole list      peer → server
 *     op=6 Watched  [u16 count] × { [32B key][u16 registered] } server → peer
 *     op=7 Unregister [32B key]                                peer → server
 *     op=8 Shared   [u8 part][u8 count] × { [u8 what][32B key][32B id]
 *                   [u8 n] × { [u8 ip_len][ip][u16 port] } }    server → server
 *                   part: 1 the first of all it has, 2 the last;
 *                   what: 0 gone, 1 registered, 2 moved; n = 0 where it is
 *                   gone, or here with no address known
 *     op=9 At       [u8 count] × { [32B id][u8 n] × [32B server] }
 *                   after a Peers or Moved naming them          server → peer
 * The first endpoint of each in Peers is where the server sees its UDP packets
 * come from; the others are what it identified itself with (its listen port at
 * the address seen, and the ones it advertised: another on the same network
 * dials those). Servers names each server at the first of those alone.
 *
 * Trust: a server's word on where a peer is, is acted on with a few dense dials,
 * the exposure PeerExchange and HolePunch already accept, and only from a peer
 * that said Hello. A server bounds what it keeps: keys per peer, peers per key,
 * keys in all, watches per peer, watchers per key, watches in all, and
 * requests (registrations, watches) per peer per second. A server of an older
 * version ignores Watch and Unregister: nothing is watched there, and what is
 * registered stays so until the link ends, as it did.
 *
 * Threading: handlers run on reactor threads; servers are chosen, dialed and
 * spoken to again, and unreached peers handed on, by tasks of the node's control
 * loop, with names looked up on its pool (node/runtime.h). All state is behind
 * one mutex, never held across a call into the network.
 */

#include "librats/core/address.h"
#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/peer/peer_id.h"
#include "librats/peer/peer_info.h"
#include "librats/subsystems/server_directory.h"
#include "librats/util/rats_export.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace librats {

class DialService;
class Runtime;
class ServiceRegistry;

class RATS_API Rendezvous final : public Subsystem {
public:
    /// A server of a network: who it is, and where it may answer, tried in turn.
    struct Server {
        PeerId                   id;
        std::vector<HostAddress> at;
    };

    struct Config {
        // ── Meeting through servers ─────────────────────────────────────────

        /// Servers to dial and keep ("host:port", a name or an address).
        std::vector<HostAddress> servers;
        /// Servers to choose from: `choose` of them per key (choose()) are
        /// dialed and kept as `servers` are. One whose name does not resolve
        /// is passed over.
        std::vector<HostAddress> candidates;
        size_t                    choose = 2;
        /// The servers of one network (file comment); set_network() changes them
        /// as the node runs. A node that serves is one of them if its own id is
        /// there.
        std::vector<Server> network;
        /// How many of them to keep, the first to connect; a node that serves
        /// keeps every one.
        size_t nearest = 2;
        /// Be at a server of each peer told of, reached by a dial or not.
        bool share_a_server = false;
        /// The keys this node is met under, registered with every server;
        /// set_keys() changes them as it runs.
        std::vector<std::string> keys;
        /// The keys watched at every server, kWatchesAtMost of them at most;
        /// set_watched() changes them as it runs.
        std::vector<std::string> watched;
        /// How often each key is registered again: the others not reached are
        /// told of anew, and tried again.
        std::chrono::milliseconds refresh{30000};
        /// How long a peer told of may take to connect by the dials alone
        /// before it is handed to Relay (or, without one, HolePunch). Covers
        /// the punch profile's eight Initials and a handshake.
        std::chrono::milliseconds punch_after{3000};
        /// The same for a peer told of by Moved: a punch after a move goes
        /// through most often not at all — the moved side's packets to the old
        /// link left the other's NAT a mapping in the way — so a circuit comes
        /// sooner. A direct link that comes up later takes its place.
        std::chrono::milliseconds punch_after_move{1000};
        /// A server not reached is dialed again after this, doubling up to
        /// `redial_max`; one lost, within this.
        std::chrono::milliseconds redial{5000};
        std::chrono::milliseconds redial_max{60000};

        // ── Serving ─────────────────────────────────────────────────────────

        /// Be a server: keep who registered what, and introduce them.
        bool serve = false;
        size_t max_keys_per_peer = 16;
        /// Peers registered under one key; one past it is answered all the
        /// same, but kept nowhere, so nobody else is told of it.
        size_t max_peers_per_key = 64;
        size_t max_keys = 4096;
        /// Keys one peer watches (past them, the rest of its list is not),
        /// watchers of one key, and watches over every peer.
        size_t max_watches_per_peer = 512;
        size_t max_watchers_per_key = 256;
        size_t max_watches = 65536;
        /// Registrations kept of each other server of the network.
        size_t max_shared = 1'000'000;
        /// How long those of one whose link is lost are kept for it to come back.
        std::chrono::milliseconds keep_shared{30000};
        /// Registrations one peer may make per window: all its keys at once,
        /// twice (one that becomes another person's takes back as many as it
        /// registers). Taking back costs nothing.
        size_t                    request_budget = 32;
        /// Watches (each a whole list) one peer may send per window.
        size_t                    watch_budget = 4;
        std::chrono::milliseconds request_window{1000};
    };

    /// What a key is registered as: a SHA-256 of it.
    using Key = std::array<uint8_t, 32>;
    static Key key_of(const std::string& key);
    /// The most keys one Watch names: a longer list is watched in part.
    static constexpr size_t kWatchesAtMost = 512;

    /// The `count` of `candidates` that `key` meets at: those ranking first by
    /// a hash of the key and each one's IP, best first; of two at one IP, the
    /// first listed. The same wherever the same servers are known.
    static std::vector<Address> choose(const Key& key, const std::vector<Address>& candidates,
                                       size_t count);

    Rendezvous();
    explicit Rendezvous(Config config);
    ~Rendezvous() override;

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

    /// The keys this node is met under from now on, in place of Config::keys
    /// or the last given: one new registered with every server at once, one
    /// left out taken back (Unregister). Servers chosen of Config::candidates
    /// stay those of the keys at the start. Any thread.
    void set_keys(const std::vector<std::string>& keys);

    /// The keys watched from now on, in place of Config::watched or the last
    /// given, told to every server at once if they differ. A key no longer
    /// watched is no longer told of. Any thread.
    void set_watched(const std::vector<std::string>& keys);
    /// The servers of the network from now on, in place of Config::network or the
    /// last given: one left out is let go of, one new dialed. Any thread.
    void set_network(std::vector<Server> network);
    /// Config::servers from now on: one left out is let go of. Any thread.
    void set_servers(const std::vector<HostAddress>& servers);

    /// How many are registered under a watched key now, as told: the most of
    /// any server's count; 0 for one not told of, or not watched.
    size_t registered(const std::string& key) const;
    /// That count of a watched key changed: a server told so, or the one that
    /// told it was lost. Runs on a reactor thread; register before start().
    void on_watched(std::function<void(const std::string& key, size_t registered)> handler);

    /// The servers connected now: peers that said Hello, or connected at an
    /// address of Config::servers.
    std::vector<PeerId> servers() const;
    /// The servers chosen of Config::candidates, once they are: every key's,
    /// best first.
    std::vector<Address> chosen() const;
    /// Whether `peer` is one of them. Known as it connects, in any connected
    /// handler, for a server of Config::servers or of the network.
    bool is_server(const PeerId& peer) const;
    /// A peer said Hello that was not known for a server as it connected. Runs
    /// on a reactor thread; register before start().
    void on_server_found(std::function<void(const PeerId&)> handler);
    /// A server told of the other servers it is connected to, where each is
    /// dialed. Runs on a reactor thread; register before start().
    void on_servers(std::function<void(const PeerId& server, const std::vector<Address>& servers)> handler);

    /// A server of the network, as this node finds it.
    struct ServerState {
        PeerId   id;
        bool     connected = false;
        uint32_t unanswered = 0;  ///< dials since it last connected; 0 also for one not needed
    };
    std::vector<ServerState> network() const;

    /// One of Config::servers, and whether it is connected.
    struct GivenState {
        HostAddress at;
        bool        connected = false;
    };
    std::vector<GivenState> given() const;

    // — diagnostics and tests —
    /// Registrations other servers of the network told this one of.
    size_t shared() const;
    /// Registrations this node keeps as a server, over every key.
    size_t registrations() const;
    /// Peers registered under `least` keys or more: with this node as a server,
    /// and with any server of the network, one at several of them once. Looks at
    /// every registration: for a report now and then.
    struct Peers {
        size_t here = 0;
        size_t anywhere = 0;
    };
    Peers registered_peers(size_t least = 1) const;
    /// Keys registered here now, what Config::max_keys bounds.
    size_t registered_keys() const;
    /// What this node, as a server, did not keep for one of its bounds, so far.
    /// Requests, not peers: one that asks again (Config::refresh) counts again.
    struct Refused {
        uint64_t registrations = 0;  ///< of a key: nobody is told of the peer there
        uint64_t watches = 0;        ///< of a key: the peer is told nothing of it
        uint64_t shared = 0;         ///< told by another server (Config::max_shared): not met here
    };
    Refused refused() const;
    /// Watches this node keeps as a server, over every key.
    size_t watches() const;
    /// Peers told of by servers and handed on, unreached, to a relay or a punch.
    uint64_t handed_on() const noexcept { return handed_on_.load(); }

private:
    struct ServerDial {
        HostAddress                          at;
        std::optional<Address>                resolved;  ///< what was dialed last
        std::chrono::steady_clock::time_point next{};
        std::chrono::milliseconds             backoff{};
    };
    struct Registered {
        std::unordered_set<PeerId, PeerId::Hash> peers;
    };
    /// A server of the network, dialed by what it is given at.
    struct NetworkServer {
        PeerId                                id;
        std::vector<HostAddress>              at;
        size_t                                turn = 0;  ///< the address dialed next
        std::chrono::steady_clock::time_point next{};
        std::chrono::milliseconds             backoff{};
        uint32_t                              unanswered = 0;
        /// Client: kept past Config::nearest, for a peer that is there.
        bool                                  wanted = false;
    };
    /// Client: a peer told of, until it is reached or handed on.
    struct Unreached {
        std::chrono::steady_clock::time_point due;
        bool moved = false;  ///< told of by Moved: reached only once its link answers
        std::chrono::steady_clock::time_point join{};  ///< its servers are joined then
        std::chrono::steady_clock::time_point latest{};  ///< handed on, joined or not
        std::vector<PeerId> servers{};  ///< it is at (At)
        bool joining = false;
    };
    using Known = ServerDirectory::Known;
    struct Budget {
        std::chrono::steady_clock::time_point window_started{};
        size_t                                spent = 0;
    };
    /// Client: a key watched, and as given.
    struct Watch {
        Key         key;
        std::string name;
    };
    /// Server: what each watcher is to be told, key by key: how many others
    /// are registered there.
    using Tell = std::unordered_map<PeerId, std::vector<std::pair<Key, size_t>>, PeerId::Hash>;
    /// Client: watched keys whose count changed, as given, and the count now.
    using Changes = std::vector<std::pair<std::string, size_t>>;

    // — reactor threads —
    void handle(const Peer& from, ByteView payload);
    void on_connected(const PeerId& peer);
    /// Client: whether `peer` connected at an address of Config::servers.
    bool at_server_address(const PeerId& peer) const;
    void on_disconnected(const PeerId& peer);
    /// Under mutex_: `server`, connected, is one no more, though its link is yet
    /// to close. The caller disconnects it.
    void leave(const PeerId& server);
    /// Client: a server said Hello.
    void on_hello(const PeerId& server);
    /// Server: `peer` registered `key`.
    void on_register(const PeerId& peer, const Key& key);
    /// Server: `peer` took `key` back.
    void on_unregister(const PeerId& peer, const Key& key);
    /// Server: `peer` watches what `body` names, in place of what it did.
    void on_watch(const PeerId& peer, ByteView body);
    /// Client: a server told how many are under keys watched.
    void on_watched_told(const PeerId& server, ByteView body);
    /// Server, under mutex_: what `key`'s watchers are to be told now.
    void tell_watchers(const Key& key, Tell& tell) const;
    /// Server: a Watched message to each, after the lock.
    void send_told(const Tell& tell);
    /// Client, under mutex_: `key`'s count, the most any server tells, noted
    /// in `changes` if it is not what it was.
    void recount(const Key& key, Changes& changes);
    /// Client: the handlers told, after the lock.
    void run_watched(const Changes& changes);
    /// Client: a server told of the other servers.
    void on_servers_told(const PeerId& server, ByteView body);
    /// Client: a server told of peers; dial them — `moved`: connected or not.
    void on_peers(const PeerId& server, ByteView body, bool moved);
    /// Server: `peer` moved; tell those it meets, and it of them.
    void on_moved(const PeerId& peer);
    /// Client: a server told which servers peers are at.
    void on_at(const PeerId& server, ByteView body);
    /// Server: another of the network told what is registered there.
    void on_shared(const PeerId& server, ByteView body);
    /// Client: a path sample of `peer`'s link; one gone dead — a peer's or a
    /// server's — has the servers spoken to.
    void on_path(const PeerId& peer, const PathStats& path);
    /// Server: whether `peer` may make another request now (Budget): a
    /// registration, or a watch.
    bool spend(const PeerId& peer);
    bool spend_watch(const PeerId& peer);

    // — outgoing —
    void register_keys(const PeerId& server);
    void register_keys(const PeerId& server, const std::vector<Key>& keys);
    void unregister_keys(const PeerId& server, const std::vector<Key>& keys);
    /// Client: give `server` the list watched (none: nothing, unless
    /// `even_none` — a list emptied is told).
    void send_watch(const PeerId& server, bool even_none = false);
    /// Server: tell `peer` of the other servers, if any came since it was last
    /// told.
    void tell_servers(const PeerId& peer);
    /// Server, under mutex_: every peer registered under `key` at any server but
    /// `except`; those connected here without their endpoints (locate()).
    std::vector<Known> known_under(const Key& key, const PeerId& except) const;
    /// Server, under mutex_: `peer`, connected here, as known_under() gives it.
    Known known_here(const Key& key, const PeerId& peer) const;
    /// Server, under mutex_: how many are registered under `key` at any server,
    /// `except` not counted.
    size_t count_under(const Key& key, const PeerId& except) const;
    /// Server: the endpoints of those connected here put in; one gone meanwhile
    /// is left with none.
    void locate(std::vector<Known>& peers) const;
    /// Server: `peers` told of to each of `to`, with the servers they are at.
    void tell_peers(uint8_t op, const std::vector<PeerId>& to, const std::vector<Known>& peers);
    /// Server: what the other servers have not been told, as far as each has
    /// room for it.
    void share();
    void share(const PeerId& server);
    /// Server: `peer`, on another link than before, told of to the other servers
    /// anew once it has said on that one where it is dialed.
    void tell_rerouted(const PeerId& peer);
    /// Server: what became of keys watched, told.
    void tell_of(const std::vector<ServerDirectory::News>& news);
    /// The server of the network with that id, under mutex_; null: none.
    NetworkServer* network_server(const PeerId& id);
    const NetworkServer* network_server(const PeerId& id) const;
    /// Client, under mutex_: be at one of `servers`, if at none of them yet.
    /// Whether it is on its way there.
    bool join(const std::vector<PeerId>& servers);

    // — control loop —
    /// Resolve Config::candidates and add the chosen to the servers dialed.
    degitx::async::Task<void> choose_servers();
    /// Dial the servers, and those lost or not reached again, until cancelled.
    degitx::async::Task<void> keep_servers();
    degitx::async::Task<void> dial_servers();
    /// Register again, and hand on whom the dials did not reach, until cancelled.
    degitx::async::Task<void> keep_meeting();
    void hand_on_unreached(std::chrono::steady_clock::time_point now);
    void refresh(std::chrono::steady_clock::time_point now);
    /// Each server's next dial due at once, and its pause the shortest again.
    void dial_afresh();
    /// Dial those of the network that are due and wanted.
    void dial_network();
    degitx::async::Task<void> dial_at(PeerId id, HostAddress at);
    /// Client: the servers of peers told of joined, as their time comes.
    void join_unreached(std::chrono::steady_clock::time_point now);

    Config                config_;
    std::vector<Key>      keys_;  ///< config_.keys, hashed, or set_keys()'; under mutex_
    PeerNetwork*          network_  = nullptr;
    ServiceRegistry*      services_ = nullptr;
    DialService*          dial_     = nullptr;
    Runtime*              runtime_  = nullptr;
    std::atomic<bool>     running_{false};
    std::atomic<uint64_t> handed_on_{0};

    mutable std::mutex mutex_;
    std::vector<NetworkServer>                           servers_of_network_;
    std::unordered_set<PeerId, PeerId::Hash>             kept_;  ///< of them, connected and kept
    // Client.
    std::vector<ServerDial>                              server_dials_;
    std::vector<Address>                                 chosen_;
    std::unordered_set<PeerId, PeerId::Hash>             servers_;     ///< said Hello
    std::unordered_set<PeerId, PeerId::Hash>             at_servers_;  ///< at a server address
    /// Let go of (leave()) and not closed yet: a Hello on its way is not answered.
    std::unordered_set<PeerId, PeerId::Hash>             leaving_;
    std::vector<std::function<void(const PeerId&)>>      found_handlers_;
    std::vector<std::function<void(const PeerId&, const std::vector<Address>&)>> servers_handlers_;
    std::vector<std::function<void(const std::string&, size_t)>> watched_handlers_;
    std::vector<Watch>                                   watched_;  ///< config_.watched, or set_watched()'s
    /// Changed since the last refresh: told again then, in case a server's
    /// budget dropped what was sent.
    bool                                                 watched_changed_ = false;
    /// Each server's counts of keys watched, as it told them.
    std::unordered_map<PeerId, std::map<Key, size_t>, PeerId::Hash> counts_;
    std::map<Key, size_t>                                seen_;  ///< the most of counts_, not 0
    std::unordered_map<PeerId, Unreached, PeerId::Hash>  unreached_;
    std::chrono::steady_clock::time_point                refresh_at_{};
    std::chrono::steady_clock::time_point                spoken_at_{};  ///< on a dead link
    // Server.
    std::map<Key, Registered>                                        registered_;
    std::unordered_map<PeerId, std::vector<Key>, PeerId::Hash>       keys_of_;
    std::unordered_map<PeerId, Budget, PeerId::Hash>                 budgets_;
    std::unordered_map<PeerId, Budget, PeerId::Hash>                 watch_budgets_;
    std::map<Key, std::unordered_set<PeerId, PeerId::Hash>>          watchers_;
    std::unordered_map<PeerId, std::vector<Key>, PeerId::Hash>       watches_of_;
    size_t                                                           watch_count_ = 0;
    Refused                                                          refused_;
    ServerDirectory                                                  directory_;
    /// Peers registered here whose link was replaced, and when: the other
    /// servers are yet to be told of them anew (tell_rerouted()).
    std::unordered_map<PeerId, std::chrono::steady_clock::time_point, PeerId::Hash> rerouted_;
    uint64_t                                                         servers_came_ = 0;  ///< Hellos heard
    std::unordered_map<PeerId, uint64_t, PeerId::Hash>               servers_told_;  ///< servers_came_ as told

    /// Held while telling another server, taken before mutex_: two threads that
    /// told it of one change each would else do so in either order.
    std::mutex sharing_;

    std::optional<Tasks> tasks_;  ///< while running
};

} // namespace librats
