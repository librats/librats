#pragma once

// ─────────────────────────────────────────────────────────────────────────────
//  bench.h — a small, self-contained micro-benchmark harness.
//
//  Header-only, no dependencies, project-agnostic. It measures competing
//  implementations side by side and prints them as one readable table, and it
//  speaks Google Benchmark's command line and JSON so the binaries plug into the
//  tools built around that format — without linking Google Benchmark itself.
//
//      int main(int argc, char** argv) {
//          bench::init(argc, argv);
//          bench::Bench b;
//          b.group("Hash · 1 KiB", "hash/1k").bytes(1024);
//          b.run("std",  [&] { ... });            // hash<std>/1k
//          b.run("mine", [&] { ... });            // hash<mine>/1k
//      }                                          // report printed on destruction
//
//  Timing. Each benchmark is calibrated to a per-round wall-time target, warmed
//  up, then timed over several rounds; the console shows the median, the JSON
//  every round. bench::do_not_optimize() / bench::clobber() keep the optimizer
//  from deleting the work being timed.
//
//  Names. Every benchmark has a stable machine name, `family<variant>/case`:
//  the group's key gives the family and the case ("parse/peers"), the run's
//  label — or an explicit variant — fills the angle brackets. A name must be
//  unique in the binary; a duplicate stops the program. Keep names stable:
//  they are what results are matched by across builds.
//
//  Counters. A run may carry exact figures next to its time — syscalls,
//  allocations, bytes held — via Result::counter(). They show as extra columns
//  and as extra numeric fields of the run's JSON records.
//
//  Command line (Google Benchmark's spelling; everything else is left in argv
//  for the suite to parse):
//
//      --benchmark_list_tests=true      print the names that would run, nothing else
//      --benchmark_filter=<regex>       run only names it matches (a leading '-' negates)
//      --benchmark_repetitions=<n>      measured rounds per benchmark
//      --benchmark_min_time=<x>s | <n>x per-round time target | fixed iterations
//      --benchmark_out=<file>           write every round as JSON
//      --benchmark_out_format=json      the only format there is
//      --benchmark_color=true|false|auto
// ─────────────────────────────────────────────────────────────────────────────

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <regex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <fcntl.h>
#  include <io.h>
#  include <windows.h>
#  if defined(_MSC_VER)
#    pragma comment(lib, "advapi32.lib")  // RegQueryValueExA, for the CPU clock
#  endif
#else
#  include <fcntl.h>
#  include <unistd.h>
#  if defined(__APPLE__)
#    include <mach-o/dyld.h>
#    include <sys/sysctl.h>
#  endif
#endif

namespace bench {

// ── Optimizer barriers ───────────────────────────────────────────────────────

#if defined(__GNUC__) || defined(__clang__)
template <typename T>
inline void do_not_optimize(const T& value) {
    asm volatile("" : : "r,m"(value) : "memory");
}
template <typename T>
inline void do_not_optimize(T& value) {
#  if defined(__clang__)
    asm volatile("" : "+r,m"(value) : : "memory");
#  else
    asm volatile("" : "+m,r"(value) : : "memory");
#  endif
}
inline void clobber() { asm volatile("" : : : "memory"); }
#else  // MSVC and friends
namespace detail {
inline void use_ptr(const volatile void* p) {
    static const volatile void* sink;
    sink = p;
}
}  // namespace detail
template <typename T>
inline void do_not_optimize(const T& value) {
    detail::use_ptr(&value);
    _ReadWriteBarrier();
}
inline void clobber() { _ReadWriteBarrier(); }
#endif

// ── Results ──────────────────────────────────────────────────────────────────

/// How a counter is shown on the console; the JSON always carries the raw value.
enum class Unit { Count, Bytes };

struct Counter {
    std::string         name;
    Unit                unit = Unit::Count;
    std::vector<double> values;  ///< one per round, or a single value for all of them
};

class Result {
public:
    std::string name;    ///< machine name, family<variant>/case
    std::string label;   ///< console label
    std::string group;   ///< console group title
    std::size_t iters = 0;           ///< iterations inside one round
    std::vector<double> round_ns;    ///< ns per op, one per measured round
    double bytes = 0;                ///< payload bytes per op (0: no MB/s)
    double items = 0;                ///< logical items per op (0: no items/s)
    std::vector<Counter> counters;

    /// False for a run the filter or the listing skipped: nothing was measured,
    /// and anything chained onto it is dropped.
    bool active() const { return active_; }

    Result& set_bytes(double b) { bytes = b; return *this; }
    Result& set_items(double n) { items = n; return *this; }

    /// An exact figure that holds for every round.
    Result& counter(const std::string& n, double v, Unit u = Unit::Count) {
        if (active_) counters.push_back(Counter{n, u, {v}});
        return *this;
    }
    /// A figure that differs per round (`v` has one value per round).
    Result& counter(const std::string& n, std::vector<double> v, Unit u = Unit::Count) {
        if (active_) counters.push_back(Counter{n, u, std::move(v)});
        return *this;
    }

    double median() const { return percentile(0.5); }
    /// Spread as a coefficient of variation (%), a compact jitter indicator.
    double cv_percent() const {
        if (round_ns.size() < 2) return 0.0;
        double m = 0;
        for (double v : round_ns) m += v;
        m /= round_ns.size();
        if (m == 0) return 0.0;
        double s = 0;
        for (double v : round_ns) s += (v - m) * (v - m);
        return 100.0 * std::sqrt(s / (round_ns.size() - 1)) / m;
    }

private:
    friend class Bench;
    bool active_ = true;

    double percentile(double p) const {
        if (round_ns.empty()) return 0.0;
        std::vector<double> v = round_ns;
        std::sort(v.begin(), v.end());
        const double      idx  = p * (v.size() - 1);
        const std::size_t lo   = static_cast<std::size_t>(idx);
        const double      frac = idx - lo;
        return lo + 1 < v.size() ? v[lo] * (1 - frac) + v[lo + 1] * frac : v[lo];
    }
};

// ── Process-wide state: options, names, the records for the JSON ─────────────

namespace detail {

struct State {
    bool        initialized = false;
    bool        list        = false;
    bool        has_filter  = false;
    bool        negate      = false;
    std::regex  filter;
    int         repetitions = 0;    ///< 0: the suite's own
    double      round_time  = 0;    ///< seconds per round; 0: the suite's own
    std::size_t fixed_iters = 0;    ///< "Nx": exactly N iterations per round
    std::string out;
    int         color = -1;         ///< -1 auto, 0 off, 1 on
    bool        tty   = false;
    std::string argv0;
    std::FILE*  list_out = nullptr; ///< the real stdout while listing
    std::set<std::string> names;
    std::vector<Result>   records;
#if defined(_WIN32)
    unsigned prev_cp = 0;
#endif
};

inline State& state() {
    static State s;
    return s;
}

inline bool parse_bool(const std::string& v) {
    return v.empty() || v == "true" || v == "1" || v == "yes" || v == "on";
}

inline void at_exit();

inline void setup_console(State& s) {
#if defined(_WIN32)
    s.tty = _isatty(_fileno(stdout)) != 0;
    // The report prints UTF-8 (µs, ·, ←, ±); a classic console would show it as
    // mojibake under its OEM code page. Restored at exit.
    s.prev_cp = GetConsoleOutputCP();
    if (s.prev_cp != CP_UTF8) SetConsoleOutputCP(CP_UTF8);
    if (s.tty) {
        HANDLE h    = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD  mode = 0;
        if (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode))
            SetConsoleMode(h, mode | 0x0004 /*ENABLE_VIRTUAL_TERMINAL_PROCESSING*/);
    }
#else
    s.tty = isatty(fileno(stdout)) != 0;
#endif
}

/// While listing, stdout goes to the null device so nothing a suite prints can
/// be read as a name; the names go to the real stdout, kept aside here.
inline void silence_stdout(State& s) {
    std::fflush(stdout);
#if defined(_WIN32)
    const int saved = _dup(_fileno(stdout));
    const int null  = _open("NUL", _O_WRONLY);
    if (saved < 0 || null < 0) return;
    _dup2(null, _fileno(stdout));
    _close(null);
    s.list_out = _fdopen(saved, "w");
#else
    const int saved = dup(fileno(stdout));
    const int null  = open("/dev/null", O_WRONLY);
    if (saved < 0 || null < 0) return;
    dup2(null, fileno(stdout));
    close(null);
    s.list_out = fdopen(saved, "w");
#endif
}

inline void ensure_init() {
    State& s = state();
    if (s.initialized) return;
    s.initialized = true;
    setup_console(s);
    std::atexit(at_exit);
}

}  // namespace detail

/// Read the --benchmark_* flags and remove them from argv; the rest is the
/// suite's to parse. Any --benchmark_* flag not listed above is accepted and
/// ignored.
inline void init(int& argc, char** argv) {
    detail::State& s = detail::state();
    if (argc > 0 && argv[0]) s.argv0 = argv[0];
    detail::ensure_init();

    int kept = 1;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg.rfind("--benchmark_", 0) != 0) {
            argv[kept++] = argv[i];
            continue;
        }
        const std::size_t eq  = arg.find('=');
        const std::string key = arg.substr(12, eq == std::string::npos ? std::string::npos : eq - 12);
        const std::string val = eq == std::string::npos ? "" : arg.substr(eq + 1);
        if (key == "list_tests") {
            s.list = detail::parse_bool(val);
        } else if (key == "filter") {
            std::string re = val;
            s.negate       = !re.empty() && re[0] == '-';
            if (s.negate) re.erase(0, 1);
            s.has_filter = !re.empty() && re != "all";
            if (s.has_filter) {
                try {
                    s.filter = std::regex(re);
                } catch (const std::regex_error&) {
                    std::fprintf(stderr, "bench: invalid --benchmark_filter regex: %s\n", re.c_str());
                    std::exit(2);
                }
            }
        } else if (key == "repetitions") {
            s.repetitions = (std::max)(1, std::atoi(val.c_str()));
        } else if (key == "min_time") {
            if (!val.empty() && val.back() == 'x')
                s.fixed_iters = static_cast<std::size_t>(std::strtoull(val.c_str(), nullptr, 10));
            else
                s.round_time = std::strtod(val.c_str(), nullptr);  // "0.5s" parses as 0.5
        } else if (key == "out") {
            s.out = val;
        } else if (key == "color") {
            s.color = val == "auto" ? -1 : detail::parse_bool(val) ? 1 : 0;
        }
    }
    argv[kept] = nullptr;
    argc       = kept;

    if (s.list) detail::silence_stdout(s);
}

/// Listing names instead of measuring them. A suite whose work does not go
/// through Bench::run() should skip that work when this is set.
inline bool listing() { return detail::state().list; }

/// Whether --benchmark_out was given.
inline bool writing_json() { return !detail::state().out.empty(); }

/// Whether `name` passes --benchmark_filter.
inline bool selected(const std::string& name) {
    const detail::State& s = detail::state();
    if (!s.has_filter) return true;
    return std::regex_search(name, s.filter) != s.negate;
}

/// ANSI colour is on: forced by --benchmark_color, else when stdout is a TTY.
inline bool color() {
    detail::ensure_init();
    const detail::State& s = detail::state();
    return s.color < 0 ? s.tty : s.color == 1;
}

/// Force colour on or off, for a suite's own --no-color.
inline void set_color(bool on) {
    detail::ensure_init();
    detail::state().color = on ? 1 : 0;
}

/// `code` when colour is on, "" otherwise — for suites printing their own tables.
inline const char* paint(const char* code) { return color() ? code : ""; }

/// Register `name`: abort on a duplicate, print it while listing, apply the
/// filter. True when the benchmark should actually be measured. For suites that
/// produce their records themselves; Bench::run() calls it for you.
inline bool claim(const std::string& name) {
    detail::ensure_init();
    detail::State& s = detail::state();
    if (!s.names.insert(name).second) {
        std::fprintf(stderr, "bench: duplicate benchmark name '%s'\n", name.c_str());
        std::exit(2);
    }
    if (!selected(name)) return false;
    if (s.list) {
        if (s.list_out) {
            std::fprintf(s.list_out, "%s\n", name.c_str());
            std::fflush(s.list_out);
        }
        return false;
    }
    return true;
}

/// Hand a finished record to the JSON output (and the progress line).
inline void submit(const Result& r) {
    detail::State& s = detail::state();
    if (s.out.empty()) return;
    s.records.push_back(r);
    // `ana gbench` advances its progress by lines starting with the name.
    std::printf("%s %.1f ns\n", r.name.c_str(), r.median());
    std::fflush(stdout);
}

/// Lowercase, everything outside [a-z0-9] folded to one '_'.
inline std::string slug(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c)) out += static_cast<char>(std::tolower(c));
        else if (!out.empty() && out.back() != '_') out += '_';
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    return out;
}

// ── Formatting ───────────────────────────────────────────────────────────────

namespace detail {

inline std::string fmt(const char* f, double v) {
    char buf[64];
    std::snprintf(buf, sizeof buf, f, v);
    return buf;
}

inline std::string fmt_time(double ns) {
    if (ns >= 1e9) return fmt("%.2f s", ns / 1e9);
    if (ns >= 1e6) return fmt("%.2f ms", ns / 1e6);
    if (ns >= 1e3) return fmt("%.2f \xC2\xB5s", ns / 1e3);  // µs
    return fmt("%.2f ns", ns);
}

inline std::string fmt_scaled(double v, const char* suffix) {
    char buf[64];
    if (v >= 1e9)      std::snprintf(buf, sizeof buf, "%.2f G%s", v / 1e9, suffix);
    else if (v >= 1e6) std::snprintf(buf, sizeof buf, "%.2f M%s", v / 1e6, suffix);
    else if (v >= 1e3) std::snprintf(buf, sizeof buf, "%.2f K%s", v / 1e3, suffix);
    else               std::snprintf(buf, sizeof buf, "%.2f %s", v, suffix);
    return buf;
}

/// Visible width of a UTF-8 string (counts code points).
inline std::size_t width(const std::string& s) {
    std::size_t n = 0;
    for (unsigned char c : s) n += (c & 0xC0) != 0x80;
    return n;
}

inline std::string pad(const std::string& s, std::size_t w, bool left = true) {
    const std::size_t n = width(s);
    if (n >= w) return s;
    return left ? s + std::string(w - n, ' ') : std::string(w - n, ' ') + s;
}

}  // namespace detail

/// Bytes as "512 B", "43 K", "5.5 M".
inline std::string fmt_bytes(double b) {
    if (b >= 1024.0 * 1024 * 1024) return detail::fmt("%.1f G", b / (1024.0 * 1024 * 1024));
    if (b >= 1024.0 * 1024)        return detail::fmt("%.1f M", b / (1024.0 * 1024));
    if (b >= 1024.0)               return detail::fmt("%.0f K", b / 1024.0);
    return detail::fmt("%.0f B", b);
}

/// A counter value as the console shows it.
inline std::string fmt_counter(double v, Unit u) {
    if (u == Unit::Bytes) return fmt_bytes(v);
    if (v == std::floor(v) && std::fabs(v) < 1e9) return detail::fmt("%.0f", v);
    return detail::fmt(std::fabs(v) >= 100 ? "%.1f" : "%.2f", v);
}

/// One line naming the compiler, the build and the machine.
inline std::string environment() {
    std::string e;
#if defined(__clang__)
    e = "clang " + std::to_string(__clang_major__) + "." + std::to_string(__clang_minor__);
#elif defined(__GNUC__)
    e = "gcc " + std::to_string(__GNUC__) + "." + std::to_string(__GNUC_MINOR__);
#elif defined(_MSC_VER)
    e = "msvc " + std::to_string(_MSC_VER);
#else
    e = "unknown compiler";
#endif
#if defined(NDEBUG)
    e += " · release";
#else
    e += " · DEBUG (numbers are meaningless)";
#endif
    e += " · " + std::to_string((std::max)(1u, std::thread::hardware_concurrency())) + " cpus";
    return e;
}

/// The suite's opening: a title in bold and the environment under it.
inline void banner(const std::string& title, const std::string& subtitle = "") {
    std::printf("%s%s%s\n", paint("\x1b[1m"), title.c_str(), paint("\x1b[0m"));
    if (!subtitle.empty()) std::printf("%s\n", subtitle.c_str());
    std::printf("%s%s%s\n", paint("\x1b[2m"), environment().c_str(), paint("\x1b[0m"));
    std::fflush(stdout);
}

// ── The harness ──────────────────────────────────────────────────────────────

struct Config {
    double min_time = 0.40;  ///< wall-time target per benchmark, all rounds (seconds)
    int    rounds   = 7;     ///< measured rounds; the median is shown
    int    warmup   = 1;     ///< warm-up rounds (timed, discarded)
    double calib    = 0.030; ///< per-round floor (seconds)
    bool   rank     = true;  ///< rank each group against its fastest ("vs best")
};

class Bench {
public:
    explicit Bench(std::string title = "") : title_(std::move(title)) { detail::ensure_init(); }
    Bench(const Bench&)            = delete;
    Bench& operator=(const Bench&) = delete;
    ~Bench() {
        if (!reported_) report();
    }

    Config& config() { return cfg_; }

    /// Start a group: `title` for the console, `key` ("family" or
    /// "family/case") for the machine names. Without a key the family is the
    /// slug of the title — unstable, so the JSON output warns about it.
    Bench& group(std::string title, std::string key = "") {
        cur_group_ = std::move(title);
        if (key.empty()) {
            key = slug(cur_group_);
            if (writing_json())
                std::fprintf(stderr, "bench: group '%s' has no key; its names follow the title\n",
                             cur_group_.c_str());
        }
        const std::size_t slash = key.find('/');
        family_ = key.substr(0, slash);
        case_   = slash == std::string::npos ? "" : key.substr(slash + 1);
        cur_bytes_ = 0;
        cur_items_ = 0;
        return *this;
    }
    /// Payload size / item count per op for the runs that follow in the group.
    Bench& bytes(double b) { cur_bytes_ = b; return *this; }
    Bench& items(double n) { cur_items_ = n; return *this; }

    /// Measure `fn` as variant slug(label): family<variant>/case.
    template <typename Fn>
    Result& run(const std::string& label, Fn&& fn) {
        return run(label, slug(label), std::forward<Fn>(fn));
    }
    /// Measure `fn` as an explicit variant.
    template <typename Fn>
    Result& run(const std::string& label, const std::string& variant, Fn&& fn) {
        std::string name = family_ + "<" + variant + ">";
        if (!case_.empty()) name += "/" + case_;
        return measure(name, label, std::forward<Fn>(fn));
    }
    /// Measure `fn` as a case of the group rather than a variant: family/case/case_key.
    /// For groups whose rows are sizes or states of one thing, not competitors.
    template <typename Fn>
    Result& run_case(const std::string& label, const std::string& case_key, Fn&& fn) {
        std::string name = family_;
        if (!case_.empty()) name += "/" + case_;
        name += "/" + case_key;
        return measure(name, label, std::forward<Fn>(fn));
    }

    void report();

private:
    template <typename Fn>
    Result& measure(const std::string& name, const std::string& label, Fn&& fn) {
        flush_pending();
        if (!claim(name)) {
            skipped_         = Result{};
            skipped_.active_ = false;
            return skipped_;
        }
        const detail::State& s = detail::state();
        Result r;
        r.name  = name;
        r.label = label;
        r.group = cur_group_;
        r.bytes = cur_bytes_;
        r.items = cur_items_;

        const int rounds = s.repetitions > 0 ? s.repetitions : cfg_.rounds;
        std::size_t iters = 1;
        if (s.fixed_iters > 0) {
            iters = s.fixed_iters;
        } else {
            // Grow the iteration count until one round takes the target time,
            // so the clock's resolution is negligible.
            const double target = s.round_time > 0
                                      ? s.round_time
                                      : (std::max)(cfg_.calib, cfg_.min_time / (std::max)(1, rounds));
            for (;;) {
                const double t = time_batch(fn, iters);
                if (t >= target || iters >= (std::size_t{1} << 31)) break;
                double scale = t > 1e-9 ? target / t * 1.25 : 4.0;
                scale        = (std::min)((std::max)(scale, 1.5), 100.0);
                iters        = (std::max)(static_cast<std::size_t>(iters * scale), iters + 1);
            }
        }
        r.iters = iters;
        for (int i = 0; i < cfg_.warmup; ++i) time_batch(fn, iters);
        for (int i = 0; i < rounds; ++i)
            r.round_ns.push_back(time_batch(fn, iters) * 1e9 / static_cast<double>(iters));

        results_.push_back(std::move(r));
        pending_ = true;
        return results_.back();
    }

    template <typename Fn>
    static double time_batch(Fn& fn, std::size_t iters) {
        using clock   = std::chrono::steady_clock;
        const auto t0 = clock::now();
        for (std::size_t i = 0; i < iters; ++i) fn();
        return std::chrono::duration<double>(clock::now() - t0).count();
    }

    void flush_pending() {
        // A result's counters are added after run() returns, so it is handed to
        // the JSON only once the next run starts or the report is printed.
        if (pending_ && !results_.empty()) submit(results_.back());
        pending_ = false;
    }

    std::string title_;
    Config      cfg_;
    std::string cur_group_, family_, case_;
    double      cur_bytes_ = 0, cur_items_ = 0;
    std::vector<Result> results_;
    Result      skipped_;
    bool        pending_  = false;
    bool        reported_ = false;
};

inline void Bench::report() {
    flush_pending();
    reported_ = true;
    if (listing() || results_.empty()) return;

    const char* RESET = paint("\x1b[0m");
    const char* DIM   = paint("\x1b[2m");
    const char* BOLD  = paint("\x1b[1m");
    const char* GREEN = paint("\x1b[32m");
    const char* YELL  = paint("\x1b[33m");
    const char* RED   = paint("\x1b[31m");

    if (!title_.empty()) std::printf("\n%s%s%s\n", BOLD, title_.c_str(), RESET);

    std::vector<std::string> order;  // groups in first-seen order
    for (const Result& r : results_)
        if (std::find(order.begin(), order.end(), r.group) == order.end()) order.push_back(r.group);

    std::size_t name_w = 8;
    for (const Result& r : results_) name_w = (std::max)(name_w, detail::width(r.label));

    for (const std::string& g : order) {
        std::vector<const Result*> rs;
        for (const Result& r : results_)
            if (r.group == g) rs.push_back(&r);

        double fastest = rs.front()->median();
        bool   any_bytes = false, any_items = false;
        std::vector<std::pair<std::string, Unit>> cols;  // counters, first-seen order
        for (const Result* r : rs) {
            fastest   = (std::min)(fastest, r->median());
            any_bytes = any_bytes || r->bytes > 0;
            any_items = any_items || r->items > 0;
            for (const Counter& c : r->counters)
                if (std::find_if(cols.begin(), cols.end(),
                                 [&](const auto& x) { return x.first == c.name; }) == cols.end())
                    cols.emplace_back(c.name, c.unit);
        }
        const bool ranked = cfg_.rank && rs.size() > 1;

        // Cells first, so every column can be sized to its widest entry.
        std::vector<std::vector<std::string>> cells(rs.size());
        for (std::size_t i = 0; i < rs.size(); ++i) {
            const Result& r   = *rs[i];
            const double  med = r.median();
            auto&         row = cells[i];
            row.push_back(detail::fmt_time(med));
            if (any_bytes || any_items) {
                const double per_sec = med > 0 ? 1e9 / med : 0;
                row.push_back(any_bytes ? (r.bytes > 0 ? detail::fmt("%.1f MB/s", r.bytes * per_sec / 1e6) : "")
                                        : (r.items > 0 ? detail::fmt_scaled(r.items * per_sec, "it/s") : ""));
            }
            if (ranked) row.push_back(detail::fmt("%.2fx", fastest > 0 ? med / fastest : 1.0));
            for (const auto& [cname, unit] : cols) {
                std::string v;
                for (const Counter& c : r.counters)
                    if (c.name == cname && !c.values.empty()) {
                        double sum = 0;
                        for (double x : c.values) sum += x;
                        v = fmt_counter(sum / c.values.size(), unit);
                    }
                row.push_back(v);
            }
        }
        std::vector<std::string> heads{"time/op"};
        if (any_bytes || any_items) heads.push_back(any_bytes ? "throughput" : "items/s");
        if (ranked) heads.push_back("vs best");
        for (const auto& c : cols) heads.push_back(c.first);
        std::vector<std::size_t> w(heads.size());
        for (std::size_t c = 0; c < heads.size(); ++c) {
            w[c] = detail::width(heads[c]);
            for (const auto& row : cells) w[c] = (std::max)(w[c], detail::width(row[c]));
        }

        std::printf("\n  %s%s%s\n  %s%s", BOLD, g.c_str(), RESET, DIM, detail::pad("", name_w).c_str());
        for (std::size_t c = 0; c < heads.size(); ++c)
            std::printf("  %s", detail::pad(heads[c], w[c], false).c_str());
        std::printf("%s\n", RESET);

        for (std::size_t i = 0; i < rs.size(); ++i) {
            const Result& r     = *rs[i];
            const double  ratio = fastest > 0 ? r.median() / fastest : 1.0;
            const bool    best  = ranked && r.median() == fastest;
            const char*   tint  = !ranked ? "" : best ? GREEN : ratio <= 1.5 ? "" : ratio <= 3.0 ? YELL : RED;
            std::printf("  %s%s%s", tint, detail::pad(r.label, name_w).c_str(), RESET);
            for (std::size_t c = 0; c < heads.size(); ++c)
                std::printf("  %s", detail::pad(cells[i][c], w[c], false).c_str());
            const double cv = r.cv_percent();
            if (cv >= 8.0) std::printf("  %s\xC2\xB1%.0f%%%s", DIM, cv, RESET);
            std::printf("\n");
        }
    }
    std::fflush(stdout);
}

// ── JSON (Google Benchmark's schema) ─────────────────────────────────────────

namespace detail {

inline std::string json_str(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    o += buf;
                } else {
                    o += static_cast<char>(c);
                }
        }
    }
    return o + "\"";
}

inline std::string json_num(double v) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%.10g", v);
    return buf;
}

inline std::string executable_path() {
    std::string p;
#if defined(_WIN32)
    char buf[MAX_PATH];
    const DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) p.assign(buf, n);
#elif defined(__APPLE__)
    char     buf[4096];
    uint32_t size = sizeof buf;
    if (_NSGetExecutablePath(buf, &size) == 0) p = buf;
#else
    char buf[4096];
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    if (n > 0) p.assign(buf, static_cast<std::size_t>(n));
#endif
    if (p.empty()) p = state().argv0;
    std::replace(p.begin(), p.end(), '\\', '/');
    return p;
}

inline std::string host_name() {
    char buf[256] = {0};
#if defined(_WIN32)
    DWORD n = sizeof buf;
    if (!GetComputerNameA(buf, &n)) return "";
#else
    if (gethostname(buf, sizeof buf - 1) != 0) return "";
#endif
    return buf;
}

inline double cpu_mhz() {
#if defined(_WIN32)
    HKEY  key;
    DWORD mhz = 0, size = sizeof mhz;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0,
                      KEY_READ, &key) == ERROR_SUCCESS) {
        RegQueryValueExA(key, "~MHz", nullptr, nullptr, reinterpret_cast<LPBYTE>(&mhz), &size);
        RegCloseKey(key);
    }
    return mhz;
#elif defined(__APPLE__)
    uint64_t hz = 0;
    size_t   size = sizeof hz;
    if (sysctlbyname("hw.cpufrequency", &hz, &size, nullptr, 0) == 0) return hz / 1e6;
    return 0;
#else
    std::FILE* f = std::fopen("/proc/cpuinfo", "r");
    if (!f) return 0;
    char   line[256];
    double mhz = 0;
    while (std::fgets(line, sizeof line, f))
        if (std::sscanf(line, "cpu MHz : %lf", &mhz) == 1 || std::sscanf(line, "cpu MHz\t: %lf", &mhz) == 1)
            break;
    std::fclose(f);
    return mhz;
#endif
}

/// Local time as ISO 8601 with a numeric offset ("2026-12-14T04:14:00+03:00").
/// The offset is computed rather than taken from strftime's %z, which some C
/// runtimes spell as a zone name.
inline std::string iso_now() {
    const std::time_t now = std::time(nullptr);
    std::tm local = *std::localtime(&now);
    std::tm utc   = *std::gmtime(&now);
    utc.tm_isdst  = local.tm_isdst;
    const long off = static_cast<long>(std::difftime(std::mktime(&local), std::mktime(&utc)));
    char buf[64];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%S", &local);
    char tz[16];
    std::snprintf(tz, sizeof tz, "%c%02ld:%02ld", off < 0 ? '-' : '+', std::labs(off) / 3600,
                  (std::labs(off) % 3600) / 60);
    return std::string(buf) + tz;
}

inline void write_json() {
    State& s = state();
    if (s.out.empty() || s.list) return;
    std::FILE* f = std::fopen(s.out.c_str(), "wb");
    if (!f) {
        std::fprintf(stderr, "bench: cannot write %s\n", s.out.c_str());
        return;
    }
#if defined(NDEBUG)
    const char* build = "release";
#else
    const char* build = "debug";
#endif
    std::fprintf(f, "{\n  \"context\": {\n");
    std::fprintf(f, "    \"date\": %s,\n", json_str(iso_now()).c_str());
    std::fprintf(f, "    \"host_name\": %s,\n", json_str(host_name()).c_str());
    std::fprintf(f, "    \"executable\": %s,\n", json_str(executable_path()).c_str());
    std::fprintf(f, "    \"num_cpus\": %u,\n", (std::max)(1u, std::thread::hardware_concurrency()));
    std::fprintf(f, "    \"mhz_per_cpu\": %.0f,\n", cpu_mhz());
    std::fprintf(f, "    \"library_build_type\": \"%s\"\n  },\n  \"benchmarks\": [", build);

    bool first = true;
    for (const Result& r : s.records) {
        const std::size_t n = r.round_ns.size();
        for (std::size_t i = 0; i < n; ++i) {
            const double t = r.round_ns[i];
            std::fprintf(f, "%s\n    {\"name\": %s, \"run_name\": %s, \"run_type\": \"iteration\", "
                            "\"repetitions\": %zu, \"repetition_index\": %zu, \"threads\": 1, "
                            "\"iterations\": %zu, \"real_time\": %s, \"time_unit\": \"ns\"",
                         first ? "" : ",", json_str(r.name).c_str(), json_str(r.name).c_str(), n, i,
                         r.iters, json_num(t).c_str());
            first = false;
            if (r.bytes > 0 && t > 0)
                std::fprintf(f, ", \"bytes_per_second\": %s", json_num(r.bytes / (t * 1e-9)).c_str());
            if (r.items > 0 && t > 0)
                std::fprintf(f, ", \"items_per_second\": %s", json_num(r.items / (t * 1e-9)).c_str());
            for (const Counter& c : r.counters) {
                if (c.values.empty()) continue;
                const double v = c.values.size() == 1 ? c.values[0] : c.values[(std::min)(i, c.values.size() - 1)];
                if (std::isfinite(v))
                    std::fprintf(f, ", %s: %s", json_str(c.name).c_str(), json_num(v).c_str());
            }
            std::fprintf(f, "}");
        }
    }
    std::fprintf(f, "\n  ]\n}\n");
    std::fclose(f);
}

inline void at_exit() {
    State& s = state();
    std::fflush(stdout);
    write_json();
    if (s.list_out) std::fflush(s.list_out);
#if defined(_WIN32)
    if (s.prev_cp && s.prev_cp != CP_UTF8) SetConsoleOutputCP(s.prev_cp);
#endif
}

}  // namespace detail

}  // namespace bench
