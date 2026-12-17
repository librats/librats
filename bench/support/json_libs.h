#pragma once

// ─────────────────────────────────────────────────────────────────────────────
//  json_libs.h — one adapter per JSON library, so a suite states an operation
//  once and runs it over every library the build has.
//
//      each_lib([&](auto lib) {
//          using L = decltype(lib);
//          b.run(L::name, [&] { auto d = L::parse(src); bench::do_not_optimize(d); });
//      });
//
//  "librats" is what librats uses (degitx::json since step 1.6) and "stable"
//  the librats::Json it used before (baseline/stable_json); both are always
//  there; nlohmann::json and RapidJSON are optional and fetched at
//  configure time. RapidJSON's allocator forwards to the global operator new, so
//  bench_mem counts its arena like every other library's heap; for the timings
//  that is the same malloc underneath.
// ─────────────────────────────────────────────────────────────────────────────

#include "framework/bench.h"
#include "support/json_data.h"
#include "baseline/stable_json.h"

#include <degitx/core/arena.hpp>
#include <degitx/json/json.hpp>

#include <array>
#include <cstddef>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <vector>

#if defined(BENCH_HAVE_NLOHMANN) || __has_include(<nlohmann/json.hpp>)
#  include <nlohmann/json.hpp>
#  define HAVE_NLOHMANN 1
#endif
#if defined(BENCH_HAVE_RAPIDJSON) || __has_include(<rapidjson/document.h>)
#  include <rapidjson/document.h>
#  include <rapidjson/prettywriter.h>
#  include <rapidjson/stringbuffer.h>
#  include <rapidjson/writer.h>
#  define HAVE_RAPIDJSON 1
#endif

namespace jsonlibs {

using bench::do_not_optimize;
using benchdata::Peer;

/// What every walk adds up, so the traversal cannot be optimized away.
struct Acc {
    long long   ints   = 0;
    double      floats = 0;
    std::size_t strs = 0, bools = 0, nulls = 0;
};

// ── librats::Json before 1.6 ─────────────────────────────────────────────────

template <class J>
struct RatsLike {
    using Dom = J;

    static Dom  parse(const std::string& s) { return J::parse(s); }
    static bool reject(const std::string& s) { return J::parse(s, nullptr, false).is_discarded(); }
    static std::string chat(const std::string& text, int n) {
        Dom o     = J::object();
        o["text"] = text;
        o["n"]    = n;
        return o.dump();
    }
    static void dump(const Dom& d) { std::string s = d.dump(); do_not_optimize(s); }
    static void pretty(const Dom& d) { std::string s = d.dump(2); do_not_optimize(s); }
    static std::string text(const Dom& d) { return d.dump(); }
    static bool equal(const Dom& a, const Dom& b) { return a == b; }

    static Dom build_peers(const std::vector<Peer>& peers) {
        Dom arr = J::array();
        for (const Peer& p : peers) {
            Dom o          = J::object();
            o["id"]        = p.id;
            o["ip"]        = p.ip;
            o["port"]      = p.port;
            o["last_seen"] = p.last_seen;
            o["score"]     = p.score;
            o["seed"]      = p.seed;
            o["agent"]     = p.agent;
            arr.push_back(std::move(o));
        }
        return arr;
    }
    static Dom build_object(const std::vector<std::string>& keys) {
        Dom o = J::object();
        for (std::size_t i = 0; i < keys.size(); ++i) o[keys[i]] = static_cast<int>(i);
        return o;
    }
    static long long sum_peers(Dom& d) {
        long long acc = 0;
        double    sc  = 0;
        for (Dom& e : d.as_array()) {
            acc += e["port"].template get<long long>();
            acc += e["last_seen"].template get<long long>();
            sc  += e["score"].template get<double>();
            if (e["seed"].template get<bool>()) ++acc;
        }
        return acc + static_cast<long long>(sc);
    }
    static long long lookup(const Dom& o, const std::vector<std::string>& keys) {
        long long acc = 0;
        for (const std::string& k : keys) acc += o[k].template get<long long>();
        return acc;
    }
    static void walk(const Dom& j, Acc& a) {
        switch (j.type()) {
            case J::Type::Object:
                for (const auto& kv : j.as_object()) { a.strs += kv.first.size(); walk(kv.second, a); }
                break;
            case J::Type::Array:
                for (const Dom& e : j.as_array()) walk(e, a);
                break;
            case J::Type::String:   a.strs += j.template get<std::string>().size(); break;
            case J::Type::Integer:
            case J::Type::Unsigned: a.ints += j.template get<long long>(); break;
            case J::Type::Float:    a.floats += j.template get<double>(); break;
            case J::Type::Boolean:  a.bools += j.template get<bool>() ? 1 : 0; break;
            default:                a.nulls++; break;
        }
    }
};

struct Stable : RatsLike<librats_stable::Json> { static constexpr const char* name = "stable"; };

// ── degitx::json, what librats uses ─────────────────────────────────────────

struct Librats {
    static constexpr const char* name = "librats";
    using Dom = degitx::json::Value;

    static Dom parse(const std::string& s) {
        auto d = degitx::json::parse(s);
        if (!d) {  // a timing of the error path would be meaningless
            std::fprintf(stderr, "degitx::json: %s\n", d.error().message().c_str());
            std::abort();
        }
        return *std::move(d);
    }
    static bool reject(const std::string& s) { return !degitx::json::parse(s); }
    // What MessageJson::on_typed does with a payload: parse into a stack arena, use, drop.
    static void receive(const std::string& s) {
        std::array<std::byte, 4096> buffer;
        degitx::MonotonicArena arena(buffer);
        auto d = degitx::json::parse(s, {}, &arena);
        do_not_optimize(d);
    }
    static std::string chat(const std::string& text, int n) {
        Dom o     = degitx::json::object();
        o["text"] = text;
        o["n"]    = n;
        return degitx::json::write(o);
    }
    static void dump(const Dom& d) { std::string s = degitx::json::write(d); do_not_optimize(s); }
    static void pretty(const Dom& d) {
        std::string s = degitx::json::write(d, {.indent = 2});
        do_not_optimize(s);
    }
    static std::string text(const Dom& d) { return degitx::json::write(d); }
    static bool equal(const Dom& a, const Dom& b) { return a == b; }

    static Dom build_peers(const std::vector<Peer>& peers) {
        Dom arr = degitx::json::array();
        for (const Peer& p : peers) {
            Dom o          = degitx::json::object();
            o["id"]        = p.id;
            o["ip"]        = p.ip;
            o["port"]      = p.port;
            o["last_seen"] = p.last_seen;
            o["score"]     = p.score;
            o["seed"]      = p.seed;
            o["agent"]     = p.agent;
            arr.push_back(std::move(o));
        }
        return arr;
    }
    static Dom build_object(const std::vector<std::string>& keys) {
        Dom o = degitx::json::object();
        for (std::size_t i = 0; i < keys.size(); ++i) o[keys[i]] = static_cast<int>(i);
        return o;
    }
    static long long sum_peers(Dom& d) {
        long long acc = 0;
        double    sc  = 0;
        for (const Dom& e : d.elements()) {
            acc += e["port"].as<long long>();
            acc += e["last_seen"].as<long long>();
            sc  += e["score"].as<double>();
            if (e["seed"].as<bool>()) ++acc;
        }
        return acc + static_cast<long long>(sc);
    }
    static long long lookup(const Dom& o, const std::vector<std::string>& keys) {
        long long acc = 0;
        for (const std::string& k : keys) acc += o[k].as<long long>();
        return acc;
    }
    static void walk(const Dom& j, Acc& a) {
        using degitx::json::Kind;
        switch (j.kind()) {
            case Kind::object:
                for (const auto& [key, value] : j.items()) { a.strs += key.size(); walk(value, a); }
                break;
            case Kind::array:
                for (const Dom& e : j.elements()) walk(e, a);
                break;
            case Kind::string:  a.strs += j.as_string().size(); break;
            case Kind::int64:   a.ints += j.as<long long>(); break;
            case Kind::uint64:  a.ints += static_cast<long long>(j.as<std::uint64_t>()); break;
            case Kind::float64: a.floats += j.as<double>(); break;
            case Kind::boolean: a.bools += j.as<bool>() ? 1 : 0; break;
            default:            a.nulls++; break;
        }
    }
};

// ── nlohmann::json ───────────────────────────────────────────────────────────

#ifdef HAVE_NLOHMANN
struct Nlohmann {
    static constexpr const char* name = "nlohmann";
    using J   = nlohmann::json;
    using Dom = J;

    static Dom  parse(const std::string& s) { return J::parse(s); }
    static bool reject(const std::string& s) { return J::parse(s, nullptr, false).is_discarded(); }
    static std::string chat(const std::string& text, int n) {
        Dom o     = J::object();
        o["text"] = text;
        o["n"]    = n;
        return o.dump();
    }
    static void dump(const Dom& d) { std::string s = d.dump(); do_not_optimize(s); }
    static void pretty(const Dom& d) { std::string s = d.dump(2); do_not_optimize(s); }
    static std::string text(const Dom& d) { return d.dump(); }
    static bool equal(const Dom& a, const Dom& b) { return a == b; }

    static Dom build_peers(const std::vector<Peer>& peers) {
        Dom arr = J::array();
        for (const Peer& p : peers) {
            Dom o          = J::object();
            o["id"]        = p.id;
            o["ip"]        = p.ip;
            o["port"]      = p.port;
            o["last_seen"] = p.last_seen;
            o["score"]     = p.score;
            o["seed"]      = p.seed;
            o["agent"]     = p.agent;
            arr.push_back(std::move(o));
        }
        return arr;
    }
    static Dom build_object(const std::vector<std::string>& keys) {
        Dom o = J::object();
        for (std::size_t i = 0; i < keys.size(); ++i) o[keys[i]] = static_cast<int>(i);
        return o;
    }
    static long long sum_peers(Dom& d) {
        long long acc = 0;
        double    sc  = 0;
        for (auto& e : d) {
            acc += e["port"].get<long long>();
            acc += e["last_seen"].get<long long>();
            sc  += e["score"].get<double>();
            if (e["seed"].get<bool>()) ++acc;
        }
        return acc + static_cast<long long>(sc);
    }
    static long long lookup(const Dom& o, const std::vector<std::string>& keys) {
        long long acc = 0;
        for (const std::string& k : keys) acc += o[k].get<long long>();
        return acc;
    }
    static void walk(const Dom& j, Acc& a) {
        if (j.is_object()) {
            for (auto it = j.begin(); it != j.end(); ++it) { a.strs += it.key().size(); walk(it.value(), a); }
        } else if (j.is_array()) {
            for (const auto& e : j) walk(e, a);
        } else if (j.is_string()) {
            a.strs += j.get<std::string>().size();
        } else if (j.is_number_float()) {
            a.floats += j.get<double>();
        } else if (j.is_number()) {
            a.ints += j.get<long long>();
        } else if (j.is_boolean()) {
            a.bools += j.get<bool>() ? 1 : 0;
        } else {
            a.nulls++;
        }
    }
};
#endif

// ── RapidJSON ────────────────────────────────────────────────────────────────

#ifdef HAVE_RAPIDJSON
/// Forwards to the global operator new, so an instrumented build counts it.
struct OpNewAllocator {
    static const bool kNeedFree = true;
    void* Malloc(std::size_t size) { return size ? ::operator new(size) : nullptr; }
    void* Realloc(void* p, std::size_t old_size, std::size_t new_size) {
        if (new_size == 0) { ::operator delete(p); return nullptr; }
        void* np = ::operator new(new_size);
        if (p) {
            std::memcpy(np, p, old_size < new_size ? old_size : new_size);
            ::operator delete(p);
        }
        return np;
    }
    static void Free(void* p) noexcept { ::operator delete(p); }
    bool operator==(const OpNewAllocator&) const { return true; }
    bool operator!=(const OpNewAllocator&) const { return false; }
};

struct Rapidjson {
    static constexpr const char* name = "rapidjson";
    using Pool = rapidjson::MemoryPoolAllocator<OpNewAllocator>;
    using Dom  = rapidjson::GenericDocument<rapidjson::UTF8<>, Pool, OpNewAllocator>;
    using Val  = rapidjson::GenericValue<rapidjson::UTF8<>, Pool>;
    using Buf  = rapidjson::GenericStringBuffer<rapidjson::UTF8<>, OpNewAllocator>;

    static Dom parse(const std::string& s) {
        Dom d;
        d.Parse(s.c_str(), s.size());
        return d;
    }
    static bool reject(const std::string& s) { return parse(s).HasParseError(); }
    static void dump(const Dom& d) {
        Buf                       sb;
        rapidjson::Writer<Buf>    w(sb);
        d.Accept(w);
        do_not_optimize(sb);
    }
    static void pretty(const Dom& d) {
        Buf                          sb;
        rapidjson::PrettyWriter<Buf> w(sb);
        w.SetIndent(' ', 2);
        d.Accept(w);
        do_not_optimize(sb);
    }
    static std::string text(const Dom& d) {
        Buf                    sb;
        rapidjson::Writer<Buf> w(sb);
        d.Accept(w);
        return std::string(sb.GetString(), sb.GetSize());
    }
    static bool equal(const Dom& a, const Dom& b) { return a == b; }

    static Dom build_peers(const std::vector<Peer>& peers) {
        Dom d;
        d.SetArray();
        auto& al = d.GetAllocator();
        for (const Peer& p : peers) {
            Val o(rapidjson::kObjectType);
            o.AddMember("id", Val(p.id.c_str(), al), al);
            o.AddMember("ip", Val(p.ip.c_str(), al), al);
            o.AddMember("port", p.port, al);
            o.AddMember("last_seen", p.last_seen, al);
            o.AddMember("score", p.score, al);
            o.AddMember("seed", p.seed, al);
            o.AddMember("agent", Val(p.agent.c_str(), al), al);
            d.PushBack(o, al);
        }
        return d;
    }
    static Dom build_object(const std::vector<std::string>& keys) {
        Dom d;
        d.SetObject();
        auto& al = d.GetAllocator();
        for (std::size_t i = 0; i < keys.size(); ++i)
            d.AddMember(Val(keys[i].c_str(), al), Val(static_cast<int>(i)), al);
        return d;
    }
    static long long sum_peers(Dom& d) {
        long long acc = 0;
        double    sc  = 0;
        for (auto& e : d.GetArray()) {
            acc += e["port"].GetInt();
            acc += e["last_seen"].GetInt64();
            sc  += e["score"].GetDouble();
            if (e["seed"].GetBool()) ++acc;
        }
        return acc + static_cast<long long>(sc);
    }
    static long long lookup(const Dom& o, const std::vector<std::string>& keys) {
        long long acc = 0;
        for (const std::string& k : keys) acc += o[k.c_str()].GetInt64();
        return acc;
    }
    static void walk(const Val& v, Acc& a) {
        if (v.IsObject()) {
            for (auto it = v.MemberBegin(); it != v.MemberEnd(); ++it) {
                a.strs += it->name.GetStringLength();
                walk(it->value, a);
            }
        } else if (v.IsArray()) {
            for (auto& e : v.GetArray()) walk(e, a);
        } else if (v.IsString()) {
            a.strs += v.GetStringLength();
        } else if (v.IsDouble()) {
            a.floats += v.GetDouble();
        } else if (v.IsInt64()) {
            a.ints += v.GetInt64();
        } else if (v.IsUint64()) {
            a.ints += static_cast<long long>(v.GetUint64());
        } else if (v.IsBool()) {
            a.bools += v.GetBool() ? 1 : 0;
        } else {
            a.nulls++;
        }
    }
};
#endif

/// Call `f(Lib{})` for every library in the build, librats first.
template <class F>
void each_lib(F&& f) {
    f(Librats{});
    f(Stable{});
#ifdef HAVE_NLOHMANN
    f(Nlohmann{});
#endif
#ifdef HAVE_RAPIDJSON
    f(Rapidjson{});
#endif
}

/// The reference libraries the build found, for the banner.
inline std::string references() {
    std::string r;
#ifdef HAVE_NLOHMANN
    r += " nlohmann";
#endif
#ifdef HAVE_RAPIDJSON
    r += " rapidjson";
#endif
    return r.empty() ? " none (configure with BENCH_FETCH_REFS=ON)" : r;
}

}  // namespace jsonlibs
