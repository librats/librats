// rats-client — the reference application for the librats Node API.
//
//   rats-client <listen_port> [options]
//
// It wires up the full set of opt-in subsystems so every capability of the
// library can be exercised from one binary. A bare Node is only the encrypted
// transport core (see node/node.h); everything below is attached explicitly.
// Every module is enabled by default ("all modules on"); use the --no-* flags to
// turn individual ones off.
//
// Options:
//   --bind <addr>          bind address (default "::" = dual-stack). e.g. 0.0.0.0, 127.0.0.1, ::1
//   --data <dir>           data directory (stable identity + reconnect/DHT store)
//   --connect <host> <port>  dial a peer at startup (repeatable)
//   --no-dht               disable DHT peer discovery (IPv4 + IPv6)
//   --no-mdns              disable mDNS (local-network) discovery
//   --no-upnp              disable UPnP / NAT-PMP port mapping
//   --no-punch             disable UDP hole punching
//   --no-relay             disable relayed circuits (the rung below punching)
//   --serve-relay          also CARRY other peers' circuits. Off by default: unlike a
//                          hole-punch rendezvous this spends real bandwidth on somebody
//                          else's traffic, so it is opted into rather than assumed
//   --no-pex               disable peer exchange (PEX)
//   --no-reconnect         disable auto-reconnection (persists targets under --data)
//   --no-ping              disable liveness ping
//   --no-bittorrent        disable BitTorrent      (only with RATS_BITTORRENT)
//   --bt-port <port>       BitTorrent listen port  (only with RATS_BITTORRENT; default 6881)
//
// Pub/sub, typed JSON messaging and file transfer are always enabled. Type
// "/help" once running for the interactive command list.

#include "librats/node/node.h"
#include "librats/subsystems/dht_discovery.h"
#include "librats/subsystems/mdns_discovery.h"
#include "librats/subsystems/pubsub.h"
#include "librats/subsystems/message_json.h"
#include "librats/subsystems/file_transfer.h"
#include "librats/subsystems/ping_service.h"
#include "librats/subsystems/port_mapping_service.h"
#include "librats/subsystems/hole_punch.h"
#include "librats/subsystems/relay.h"
#include "librats/subsystems/peer_exchange.h"
#include "librats/subsystems/reconnection.h"
#include "librats/core/address.h"
#ifdef RATS_BITTORRENT
#include "librats/subsystems/bittorrent.h"
#endif
#ifdef RATS_STORAGE
#include "librats/storage/storage.h"
#endif

#include <degitx/json/value.hpp>
#include <degitx/log/logger.hpp>
#include <degitx/log/sinks.hpp>

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

using namespace librats;

namespace {

// Subsystems we keep raw pointers to so the command loop can drive them. The Node
// owns them (add_subsystem moves ownership); the pointers stay valid until the
// command loop exits and node.stop() runs.
struct Subsystems {
    PubSub*               pubsub    = nullptr;
    FileTransfer*         files     = nullptr;
    PingService*          ping      = nullptr;
    ReconnectionService*  reconnect = nullptr;
    DhtDiscovery*         dht       = nullptr;
    HolePunch*            punch     = nullptr;
    Relay*                relay     = nullptr;
#ifdef RATS_BITTORRENT
    Bittorrent*           bittorrent = nullptr;
#endif
#ifdef RATS_STORAGE
    StorageManager*       storage   = nullptr;
#endif
};

std::vector<std::string> split(const std::string& line) {
    std::vector<std::string> out;
    std::istringstream in(line);
    std::string tok;
    while (in >> tok) out.push_back(tok);
    return out;
}

std::string to_text(ByteView v) {
    return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

// Parse a 40-character hex string into a 20-byte DHT info hash. Returns false if
// the input is not exactly 40 hex digits (so the caller can fall back to hashing
// a free-form key instead).
bool parse_info_hash(const std::string& hex, InfoHash& out) {
    if (hex.size() != out.size() * 2) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < out.size(); ++i) {
        const int hi = nibble(hex[2 * i]), lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::string info_hash_hex(const InfoHash& h) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    s.reserve(h.size() * 2);
    for (uint8_t b : h) { s.push_back(digits[b >> 4]); s.push_back(digits[b & 0xf]); }
    return s;
}

void print_help() {
    std::cout <<
        "commands:\n"
        "  <text>                     broadcast on the \"chat\" channel\n"
        "  /peers                     list connected peers (index, id, RTT)\n"
        "  /connect <host> <port>     dial a peer\n"
        "  /sub <topic>               subscribe to a pub/sub topic\n"
        "  /unsub <topic>             unsubscribe\n"
        "  /pub <topic> <text...>     publish to a topic\n"
        "  /msg <text...>             send a typed JSON message (type \"msg\")\n"
        "  /file <peer#> <path>       send a file to a peer (index from /peers)\n"
        "  /reconnect <host> <port>   add an auto-reconnect target\n"
        "  /rmreconnect <host> <port> remove an auto-reconnect target\n"
        "  /dhtfind <hash|key>        find peers via DHT (40-hex infohash, or a key string)\n"
        "  /punch <peer_id>           reach a NATed peer by hole punching (full hex id)\n"
        "  /relay <peer_id>           reach a peer through a third node (full hex id)\n"
#ifdef RATS_BITTORRENT
        "  /magnet <uri>              add a magnet link (downloads into ./downloads)\n"
        "  /torrent <file>            add a .torrent file\n"
        "  /bt                        show BitTorrent status\n"
#endif
#ifdef RATS_DHT_SPIDER
        "  /spider <on|off>           toggle DHT spider mode (infohash crawler)\n"
#endif
#ifdef RATS_STORAGE
        "  /put <key> <value>         set a distributed-storage key\n"
        "  /get <key>                 read a distributed-storage key\n"
#endif
        "  /help                      this help\n"
        "  /quit                      exit\n";
}

// Resolve a peer by its index in the current snapshot (as shown by /peers).
bool peer_at(Node& node, size_t index, PeerId& out) {
    auto peers = node.peers();
    if (index >= peers.size()) return false;
    out = peers[index].id;
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: " << argv[0] << " <listen_port> [--bind addr] [--data dir]"
                     " [--connect host port] [--no-dht] [--no-mdns] [--no-upnp]"
                     " [--no-punch] [--no-relay] [--serve-relay] [--no-pex]"
                     " [--no-reconnect] [--no-ping]"
#ifdef RATS_BITTORRENT
                     " [--no-bittorrent] [--bt-port port]"
#endif
                     "\n";
        return 1;
    }

    // The library's log goes to the console (stderr): the full DEBUG level in a Debug build,
    // INFO in a Release one. Delivery is asynchronous, so a slow terminal never holds up a
    // reactor thread; if the logging thread cannot start, records are written synchronously.
    degitx::log::add_sink(degitx::log::console_sink());
#ifndef NDEBUG
    // A bare level is always a valid specification.
    static_cast<void>(degitx::log::set_levels("debug"));
#endif
    const auto async_logging = degitx::log::AsyncLogging::start();

    NodeConfig config;
    config.listen_port = static_cast<uint16_t>(std::stoi(argv[1]));
    config.bind_address = "::";  // dual-stack by default

    // Every module is on by default; --no-* turns one off. ("enable all modules")
    bool use_dht = true, use_mdns = true, use_upnp = true, use_pex = true,
         use_reconnect = true, use_ping = true, use_punch = true, use_relay = true;
    // Carrying other peers' circuits is the one thing here that spends this node's
    // bandwidth on somebody else's traffic, so it is the one thing not on by default.
    bool serve_relay = false;
#ifdef RATS_BITTORRENT
    bool use_bittorrent = true;
    uint16_t bt_port = 6881;
#endif
    std::vector<Address> dial_at_start;

    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if      (arg == "--bind" && i + 1 < argc)   config.bind_address = argv[++i];
        else if (arg == "--data" && i + 1 < argc)   config.data_dir = argv[++i];
        else if (arg == "--connect" && i + 2 < argc) {
            if (auto ip = IpAddress::parse(argv[i + 1]))
                dial_at_start.push_back(Address{*ip, static_cast<uint16_t>(std::stoi(argv[i + 2]))});
            else
                std::cerr << "--connect: '" << argv[i + 1] << "' is not a numeric IP address\n";
            i += 2;
        }
        else if (arg == "--no-dht")       use_dht = false;
        else if (arg == "--no-mdns")      use_mdns = false;
        else if (arg == "--no-upnp")      use_upnp = false;
        else if (arg == "--no-punch")     use_punch = false;
        else if (arg == "--no-relay")     use_relay = false;
        else if (arg == "--serve-relay")  serve_relay = true;
        else if (arg == "--no-pex")       use_pex = false;
        else if (arg == "--no-reconnect") use_reconnect = false;
        else if (arg == "--no-ping")      use_ping = false;
#ifdef RATS_BITTORRENT
        else if (arg == "--no-bittorrent") use_bittorrent = false;
        else if (arg == "--bt-port" && i + 1 < argc) bt_port = static_cast<uint16_t>(std::stoi(argv[++i]));
#endif
        else std::cerr << "ignoring unknown argument: " << arg << "\n";
    }

    Node node(config);
    Subsystems sub;

    // — always-on demo subsystems: pub/sub, typed messaging, file transfer —
    {
        auto pubsub = std::make_unique<PubSub>();
        sub.pubsub = pubsub.get();
        node.add_subsystem(std::move(pubsub));

        node.add_subsystem(std::make_unique<MessageJson>());  // reached via node.json()

        auto files = std::make_unique<FileTransfer>("./downloads");
        sub.files = files.get();
        node.add_subsystem(std::move(files));
    }

    // — optional subsystems, all enabled by default (gated by --no-* flags) —
    // DHT is attached BEFORE BitTorrent so the BitTorrent client can borrow this
    // same Kademlia node (one shared swarm) instead of standing up a second one.
    if (use_dht) {
        DhtDiscovery::Config dc;
        dc.data_dir = config.data_dir;  // co-locate routing tables with identity + peers
        auto dht = std::make_unique<DhtDiscovery>(std::move(dc));
        sub.dht = dht.get();
        node.add_subsystem(std::move(dht));
    }
    if (use_mdns)
        node.add_subsystem(std::make_unique<MdnsDiscovery>());
    if (use_upnp)
        node.add_subsystem(std::make_unique<PortMappingService>());
    // The rest of the connectivity ladder, in the order it is climbed: a punch for the
    // peers port mapping cannot reach, a relayed circuit for the peers a punch cannot
    // reach either. Attach order between these two does not matter -- each resolves the
    // other through the ServiceRegistry in start(), by which point every attach() has
    // run -- and with both on the ladder runs itself: PEX hands an undialable peer to
    // HolePunch, HolePunch hands a hopeless one to Relay, and a circuit that comes up
    // asks for a punch to replace itself with a direct link.
    if (use_punch) {
        auto punch = std::make_unique<HolePunch>();
        sub.punch = punch.get();
        node.add_subsystem(std::move(punch));
    }
    if (use_relay) {
        Relay::Config rlc;
        rlc.serve = serve_relay;
        auto relay = std::make_unique<Relay>(rlc);
        sub.relay = relay.get();
        node.add_subsystem(std::move(relay));
    }
    if (use_pex)
        node.add_subsystem(std::make_unique<PeerExchange>());
    if (use_ping) {
        auto ping = std::make_unique<PingService>();
        sub.ping = ping.get();
        node.add_subsystem(std::move(ping));
    }
    if (use_reconnect) {
        ReconnectionService::Config rc;
        if (!config.data_dir.empty()) rc.store_path = config.data_dir + "/peers.json";
        rc.max_attempts = 10;  // give up on a persistently-dead target rather than retry forever
        auto reconnect = std::make_unique<ReconnectionService>(rc);
        sub.reconnect = reconnect.get();
        node.add_subsystem(std::move(reconnect));
    }
#ifdef RATS_BITTORRENT
    if (use_bittorrent) {
        Bittorrent::Config bc;
        bc.client.listen_port  = bt_port;
        bc.client.download_path = "./downloads";
        bc.use_node_dht = use_dht;  // share the node's DHT swarm when DHT is on
        auto bittorrent = std::make_unique<Bittorrent>(bc);
        sub.bittorrent = bittorrent.get();
        node.add_subsystem(std::move(bittorrent));
    }
#endif
#ifdef RATS_STORAGE
    {
        auto storage = std::make_unique<StorageManager>();
        sub.storage = storage.get();
        node.add_subsystem(std::move(storage));
    }
#endif

    // — core + subsystem event wiring (register before start()) —
    node.on_peer_connected([&](const Peer& peer) {
        std::cout << "[+] peer connected: " << peer.id().short_hex() << "\n";
        if (sub.reconnect) {  // remember dialed peers for reconnection
            auto info = peer.info();
            if (info) for (const Address& a : info->addresses) sub.reconnect->add(a);
        }
    });
    node.on_peer_disconnected([](const PeerId& id, CloseReason reason) {
        std::cout << "[-] peer disconnected: " << id.short_hex()
                  << " (" << to_string(reason) << ")\n";
    });
    node.on("chat", [](const Peer& peer, ByteView data) {
        std::cout << peer.id().short_hex() << ": " << to_text(data) << "\n";
    });

    node.json()->on("msg", [](const PeerId& from, const degitx::json::Value& data) {
        std::cout << "[msg] " << from.short_hex() << ": " << data.value("text", "") << "\n";
    });

    // Auto-accept incoming files into ./downloads and report progress/result.
    std::filesystem::create_directories("./downloads");
    sub.files->on_offer([&](const FileTransfer::Offer& offer) {
        std::cout << "[file] offer from " << offer.from.short_hex() << ": " << offer.name
                  << " (" << offer.size << " bytes) — accepting into ./downloads\n";
        if (Status accepted = sub.files->accept(offer.from, offer.id, "./downloads/" + offer.name); !accepted)
            std::cout << "[file] could not accept: " << accepted.error().message() << "\n";
    });
    sub.files->on_complete([](const librats::PeerId& from, uint64_t id, bool ok, const std::string& path) {
        std::cout << "[file] transfer " << id << " with " << from.short_hex() << (ok ? " complete: " : " FAILED: ") << path << "\n";
    });

    if (Status started = node.start(); !started) {
        std::cerr << "failed to start node: " << started.error().message() << "\n";
        return 1;
    }
    std::cout << "node " << node.local_id().short_hex() << " listening on port " << node.listen_port()
              << " (dht=" << use_dht << " mdns=" << use_mdns << " upnp=" << use_upnp
              << " punch=" << use_punch
              << " relay=" << use_relay << (use_relay && serve_relay ? " (serving)" : "")
              << " pex=" << use_pex << " reconnect=" << use_reconnect << " ping=" << use_ping
#ifdef RATS_BITTORRENT
              << " bittorrent=" << use_bittorrent
#endif
              << ")\n"
              // Full, not short_hex: /punch and /relay take a whole id, and this is
              // the only place one can be copied from.
              << "peer id: " << node.local_id().to_hex() << "\n"
              << "type /help for commands\n";

    for (const Address& a : dial_at_start) {
        std::cout << "dialing " << a.to_string() << "\n";
        node.connect(a);
    }

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        if (line[0] != '/') { node.broadcast("chat", ByteView(line)); continue; }

        const auto args = split(line);
        const std::string& cmd = args[0];

        if (cmd == "/quit") break;
        else if (cmd == "/help") print_help();
        else if (cmd == "/peers") {
            auto peers = node.peers();
            std::cout << peers.size() << " peer(s):\n";
            for (size_t i = 0; i < peers.size(); ++i) {
                std::cout << "  [" << i << "] " << peers[i].id.short_hex();
                if (sub.ping) {
                    auto rtt = sub.ping->last_rtt(peers[i].id);
                    if (rtt) std::cout << "  rtt=" << rtt->count() << "ms";
                }
                std::cout << "\n";
            }
        }
        else if (cmd == "/connect" && args.size() >= 3)
            node.connect(args[1], static_cast<uint16_t>(std::stoi(args[2])));
        else if (cmd == "/sub" && args.size() >= 2) {
            const std::string topic = args[1];
            sub.pubsub->subscribe(topic, [topic](const PeerId& from, const std::string&, ByteView data) {
                std::cout << "[" << topic << "] " << from.short_hex() << ": " << to_text(data) << "\n";
            });
            std::cout << "subscribed to " << topic << "\n";
        }
        else if (cmd == "/unsub" && args.size() >= 2)
            sub.pubsub->unsubscribe(args[1]);
        else if (cmd == "/pub" && args.size() >= 3) {
            const std::string topic = args[1];
            const std::string body = line.substr(line.find(args[2]));
            sub.pubsub->publish(topic, ByteView(body));
        }
        else if (cmd == "/msg" && args.size() >= 2) {
            const std::string body = line.substr(line.find(args[1]));
            node.json()->broadcast("msg", degitx::json::Value{{"text", body}});
        }
        else if (cmd == "/file" && args.size() >= 3) {
            PeerId to;
            if (!peer_at(node, std::stoul(args[1]), to)) { std::cout << "no such peer index\n"; continue; }
            const Result<uint64_t> id = sub.files->send_file(to, args[2]);
            if (id) std::cout << "sending file, transfer id " << *id << "\n";
            else    std::cout << "send failed: " << id.error().message() << "\n";
        }
        else if (cmd == "/reconnect" && args.size() >= 3) {
            if (!sub.reconnect) { std::cout << "reconnect not enabled (--no-reconnect)\n"; continue; }
            auto ip = IpAddress::parse(args[1]);
            if (!ip) { std::cout << "'" << args[1] << "' is not a numeric IP address\n"; continue; }
            sub.reconnect->add(Address{*ip, static_cast<uint16_t>(std::stoi(args[2]))});
        }
        else if (cmd == "/rmreconnect" && args.size() >= 3) {
            if (!sub.reconnect) { std::cout << "reconnect not enabled (--no-reconnect)\n"; continue; }
            auto ip = IpAddress::parse(args[1]);
            if (!ip) { std::cout << "'" << args[1] << "' is not a numeric IP address\n"; continue; }
            sub.reconnect->remove(Address{*ip, static_cast<uint16_t>(std::stoi(args[2]))});
        }
        else if (cmd == "/dhtfind" && args.size() >= 2) {
            if (!sub.dht) { std::cout << "dht not enabled (--no-dht)\n"; continue; }
            DhtClient* dht = sub.dht->dht_client();
            if (!dht) { std::cout << "dht not running yet\n"; continue; }
            // Accept a 40-hex infohash directly; otherwise treat the argument as a
            // free-form key and hash it (same scheme DhtDiscovery uses internally).
            InfoHash hash;
            if (!parse_info_hash(args[1], hash)) hash = DhtDiscovery::hash_for_key(args[1]);
            std::cout << "searching DHT for " << info_hash_hex(hash) << " ...\n";
            // The callback fires on a DHT thread, possibly several times as peers
            // trickle in. Capture nothing but std::cout (process-lived).
            dht->find_peers(hash, [](const std::vector<Address>& peers, const InfoHash& h) {
                std::cout << "[dht] " << peers.size() << " peer(s) for " << info_hash_hex(h) << ":\n";
                for (const Address& a : peers) std::cout << "    " << a.to_string() << "\n";
            });
        }
        else if (cmd == "/punch" && args.size() >= 2) {
            if (!sub.punch) { std::cout << "hole punching not enabled (--no-punch)\n"; continue; }
            const auto id = PeerId::from_hex(args[1]);
            if (!id) { std::cout << "not a peer id: " << args[1] << "\n"; continue; }
            // False is routine rather than an error: already connected, already trying,
            // in cooldown, or nothing punchable to advertise yet. With Relay attached
            // the hopeless cases are handed on from inside punch() anyway.
            std::cout << (sub.punch->punch(*id) ? "punching ...\n"
                                                : "nothing to do (see the log for why)\n");
        }
        else if (cmd == "/relay" && args.size() >= 2) {
            if (!sub.relay) { std::cout << "relaying not enabled (--no-relay)\n"; continue; }
            const auto id = PeerId::from_hex(args[1]);
            if (!id) { std::cout << "not a peer id: " << args[1] << "\n"; continue; }
            std::cout << (sub.relay->connect_via_relay(*id)
                              ? "looking for a relay ...\n"
                              : "nothing to do (connected, already trying, in cooldown,"
                                " or no peer could carry it)\n");
        }
#ifdef RATS_BITTORRENT
        else if (cmd == "/magnet" && args.size() >= 2) {
            if (!sub.bittorrent) { std::cout << "bittorrent not enabled (--no-bittorrent)\n"; continue; }
            auto t = sub.bittorrent->client()->add_magnet(args[1], "./downloads");
            std::cout << (t ? "added magnet\n" : "failed to add magnet\n");
        }
        else if (cmd == "/torrent" && args.size() >= 2) {
            if (!sub.bittorrent) { std::cout << "bittorrent not enabled (--no-bittorrent)\n"; continue; }
            auto t = sub.bittorrent->client()->add_torrent_file(args[1], "./downloads");
            std::cout << (t ? "added torrent\n" : "failed to add torrent\n");
        }
        else if (cmd == "/bt") {
            if (!sub.bittorrent) { std::cout << "bittorrent not enabled (--no-bittorrent)\n"; continue; }
            auto* c = sub.bittorrent->client();
            std::cout << "torrents=" << c->num_torrents()
                      << " dl=" << c->total_download_rate() << "B/s"
                      << " ul=" << c->total_upload_rate() << "B/s"
                      << " peers=" << c->total_peers()
                      << " dht=" << (sub.bittorrent->using_node_dht() ? "shared" : "own") << "\n";
        }
#endif
#ifdef RATS_DHT_SPIDER
        else if (cmd == "/spider" && args.size() >= 2) {
            if (!sub.dht) { std::cout << "dht not enabled (--no-dht)\n"; continue; }
            DhtClient* dht = sub.dht->dht_client();
            if (!dht) { std::cout << "dht not running yet\n"; continue; }
            const std::string& v = args[1];
            dht->set_spider_mode(v == "on" || v == "1" || v == "true");
            std::cout << "spider mode " << (dht->is_spider_mode() ? "on" : "off") << "\n";
        }
#endif
#ifdef RATS_STORAGE
        else if (cmd == "/put" && args.size() >= 3) {
            if (Status stored = sub.storage->put(args[1], args[2]); stored)
                std::cout << "stored " << args[1] << "\n";
            else
                std::cout << "not stored: " << stored.error().message() << "\n";
        }
        else if (cmd == "/get" && args.size() >= 2) {
            auto v = sub.storage->get_string(args[1]);
            std::cout << args[1] << " = " << (v ? *v : std::string("<none>")) << "\n";
        }
#endif
        else std::cout << "unknown command (try /help)\n";
    }

    node.stop();
    return 0;
}
