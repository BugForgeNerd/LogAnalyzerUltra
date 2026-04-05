#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <numeric>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cache_storage.h"

using namespace std;
namespace fs = std::filesystem;

namespace {

enum class Command { None, Page, Count, Facets, Stats, Help, Version, BuildIndex, Status, ClearIndex, ClearCache, ClearAll, ExportCsv };
enum class MultiLineMode { On, Off, Pass, Ignore };

enum class FacetDimension { None, Type, Sender, ObjectId };

constexpr const char* kProgramName = "loganalyzer-ultra";
constexpr const char* kProgramVersion = "0.1.5_beta4";
constexpr const char* kProgramInfoUrl = "https://github.com/BugForgeNerd/LogAnalyzerUltra";

/**
 * Datenstruktur für filters.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct Filters {
    set<string> objectIds;
    set<string> types;
    set<string> senders;
    string text;
    uint64_t timeFrom = 0;
    uint64_t timeTo = 0;
};

/**
 * Datenstruktur für options.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct Options {
    Command command = Command::None;
    string file;
    string indexFile;
    string outputFile;
    size_t page = 0;
    size_t pageSize = 100;
    bool useOffsetLimit = false;
    size_t offset = 0;
    size_t limit = 0;
    bool includeTotal = false;
    bool withIntersections = false;
    bool includeObjectIdFacets = false;
    bool noIndex = false;
    bool profile = false;
    bool useSnapshotRead = false;
    uint64_t snapshotSize = 0;
    MultiLineMode multilineMode = MultiLineMode::On;
    Filters filters;
};

/**
 * Datenstruktur für record.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct Record {
    string zeitstempel;
    uint64_t timeKey = 0;
    string objektId;
    string typ;
    string sender;
    string meldung;
    uint64_t startOffset = 0;
    uint64_t endOffset = 0;
};

/**
 * Datenstruktur für dict entry.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct DictEntry {
    string value;
    uint32_t count = 0;
};

/**
 * Datenstruktur für pair count entry.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct PairCountEntry {
    uint32_t otherId = 0;
    uint32_t count = 0;
};

/**
 * Datenstruktur für record meta.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct RecordMeta {
    uint64_t timeKey = 0;
    uint64_t startOffset = 0;
    uint64_t endOffset = 0;
    uint32_t typeId = 0;
    uint32_t senderId = 0;
    uint32_t objectIdId = 0;
};

/**
 * Datenstruktur für stats result.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct StatsResult {
    uint64_t total = 0;
    vector<uint64_t> typeCounts;
    vector<uint64_t> senderCounts;
    vector<uint64_t> objectIdCounts;
};

/**
 * Datenstruktur für page result.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct PageResult {
    vector<Record> rows;
    bool hasMore = false;
    uint64_t total = 0;
};

/**
 * Datenstruktur für analysis data.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct AnalysisData {
    uint64_t logSize = 0;
    uint64_t logMTime = 0;
    string multilineMode;
    vector<DictEntry> types;
    vector<DictEntry> senders;
    vector<DictEntry> objectIds;
    vector<RecordMeta> records;
    vector<vector<uint32_t>> typePostings;
    vector<vector<uint32_t>> senderPostings;
    vector<vector<uint32_t>> objectIdPostings;
    vector<vector<PairCountEntry>> typeToSenderCounts;
    vector<vector<PairCountEntry>> senderToTypeCounts;
};

/**
 * Datenstruktur für query cache.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct QueryCache {
    uint64_t logSize = 0;
    uint64_t logMTime = 0;
    string signature;
    vector<uint32_t> hitIds;
};

/**
 * Datenstruktur für analysis header.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct AnalysisHeader {
    uint64_t logSize = 0;
    uint64_t logMTime = 0;
    string multilineMode;
    uint64_t typeCount = 0;
    uint64_t senderCount = 0;
    uint64_t objectIdCount = 0;
    uint64_t recordCount = 0;
    uint64_t typesOffset = 0;
    uint64_t sendersOffset = 0;
    uint64_t objectIdsOffset = 0;
    uint64_t recordsOffset = 0;
    uint64_t typePostingsOffset = 0;
    uint64_t senderPostingsOffset = 0;
    uint64_t objectIdPostingsOffset = 0;
    uint64_t typeSenderCountsOffset = 0;
    uint64_t senderTypeCountsOffset = 0;
};


bool g_profileEnabled = false;

/**
 * Datenstruktur für profile stats.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct ProfileStats {
    unordered_map<string, uint64_t> totalNs;
    unordered_map<string, uint64_t> calls;
};

/**
 * Liefert die globalen Profilstatistiken.
 * Parameter: keine
 * Rückgabewert: ProfileStats&
 */
ProfileStats& profileStats() {
    static ProfileStats stats;
    return stats;
}

/**
 * Erfasst eine gemessene Profilzeit.
 * Parameter:
 * name: Parameter
 * ns: Parameter
 * Rückgabewert: void
 */
void profileAdd(const char* name, uint64_t ns) {
    if (!g_profileEnabled) return;
    auto& stats = profileStats();
    stats.totalNs[name] += ns;
    stats.calls[name] += 1;
    const double ms = static_cast<double>(ns) / 1000000.0;
    cerr << "[profile] " << name << ": " << fixed << setprecision(3) << ms << " ms\n";
}

/**
 * RAII-Profiler für einen Codeblock.
 * Parameter: keine
 * Rückgabewert: keine
 */
class ScopedProfile {
public:
    explicit ScopedProfile(const char* name) : name_(name) {
        if (g_profileEnabled) start_ = chrono::steady_clock::now();
    }

    ~ScopedProfile() {
        if (!g_profileEnabled) return;
        const auto end = chrono::steady_clock::now();
        const auto ns = chrono::duration_cast<chrono::nanoseconds>(end - start_).count();
        profileAdd(name_, static_cast<uint64_t>(ns));
    }

private:
    const char* name_;
    chrono::steady_clock::time_point start_{};
};

/**
 * Gibt die gesammelte Profilzusammenfassung aus.
 * Parameter: keine
 * Rückgabewert: void
 */
void emitProfileSummary() {
    if (!g_profileEnabled) return;
    auto& stats = profileStats();
    cerr << "[profile] ---- summary ----\n";
    vector<pair<string, uint64_t>> rows;
    rows.reserve(stats.totalNs.size());
    for (const auto& kv : stats.totalNs) rows.push_back(kv);
    sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    for (const auto& row : rows) {
        const auto it = stats.calls.find(row.first);
        const uint64_t calls = (it != stats.calls.end()) ? it->second : 0ULL;
        const double ms = static_cast<double>(row.second) / 1000000.0;
        cerr << "[profile] " << row.first << ": " << fixed << setprecision(3) << ms
             << " ms";
        if (calls > 1) cerr << " (" << calls << " calls)";
        cerr << "\n";
    }
}

/**
 * RAII-Guard zum Ausgeben der Profilzusammenfassung.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct ProfileSummaryGuard {
    ~ProfileSummaryGuard() { emitProfileSummary(); }
};

/**
 * Trimmt führende und nachfolgende Whitespaces.
 * Parameter:
 * sv: Parameter
 * Rückgabewert: string
 */
string trim(string_view sv) {
    size_t start = 0;
    while (start < sv.size() && isspace(static_cast<unsigned char>(sv[start]))) ++start;
    size_t end = sv.size();
    while (end > start && isspace(static_cast<unsigned char>(sv[end - 1]))) --end;
    return string(sv.substr(start, end - start));
}

/**
 * Teilt einen CSV-String in Einzelwerte auf.
 * Parameter:
 * input: Parameter
 * Rückgabewert: vector<string>
 */
vector<string> splitCsv(const string& input) {
    vector<string> out;
    string current;
    for (char c : input) {
        if (c == ',') {
            string t = trim(current);
            if (!t.empty()) out.push_back(t);
            current.clear();
        } else {
            current.push_back(c);
        }
    }
    string t = trim(current);
    if (!t.empty()) out.push_back(t);
    return out;
}

/**
 * Übernimmt CSV-Werte in eine Zielmenge.
 * Parameter:
 * input: Parameter
 * target: Parameter
 * Rückgabewert: void
 */
void addCsvToSet(const string& input, set<string>& target) {
    for (const auto& entry : splitCsv(input)) target.insert(entry);
}

/**
 * Prüft, ob an einer Position eine Ziffer steht.
 * Parameter:
 * s: Parameter
 * pos: Parameter
 * Rückgabewert: inline bool
 */
inline bool isDigitAt(const string& s, size_t pos) {
    return pos < s.size() && isdigit(static_cast<unsigned char>(s[pos]));
}

/**
 * Prüft auf kurzes US-Zeitstempelformat.
 * Parameter:
 * s: Parameter
 * Rückgabewert: bool
 */
bool isTimestampUsShort(const string& s) {
    return s.size() >= 17 &&
           isDigitAt(s, 0) && isDigitAt(s, 1) && s[2] == '/' &&
           isDigitAt(s, 3) && isDigitAt(s, 4) && s[5] == '/' &&
           isDigitAt(s, 6) && isDigitAt(s, 7) && s[8] == ' ' &&
           isDigitAt(s, 9) && isDigitAt(s, 10) && s[11] == ':' &&
           isDigitAt(s, 12) && isDigitAt(s, 13) && s[14] == ':' &&
           isDigitAt(s, 15) && isDigitAt(s, 16);
}

/**
 * Prüft auf langes deutsches Zeitstempelformat.
 * Parameter:
 * s: Parameter
 * Rückgabewert: bool
 */
bool isTimestampDeLong(const string& s) {
    return s.size() >= 19 &&
           isDigitAt(s, 0) && isDigitAt(s, 1) && s[2] == '.' &&
           isDigitAt(s, 3) && isDigitAt(s, 4) && s[5] == '.' &&
           isDigitAt(s, 6) && isDigitAt(s, 7) && isDigitAt(s, 8) && isDigitAt(s, 9) && s[10] == ' ' &&
           isDigitAt(s, 11) && isDigitAt(s, 12) && s[13] == ':' &&
           isDigitAt(s, 14) && isDigitAt(s, 15) && s[16] == ':' &&
           isDigitAt(s, 17) && isDigitAt(s, 18);
}

/**
 * Prüft, ob eine Zeile einen neuen Record startet.
 * Parameter:
 * line: Parameter
 * Rückgabewert: bool
 */
bool isRecordStart(const string& line) {
    return isTimestampUsShort(line) || isTimestampDeLong(line);
}

/**
 * Liest zwei Ziffern als Zahl aus.
 * Parameter:
 * s: Parameter
 * pos: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t parseTwo(const string& s, size_t pos) {
    return static_cast<uint64_t>((s[pos] - '0') * 10 + (s[pos + 1] - '0'));
}

/**
 * Liest vier Ziffern als Zahl aus.
 * Parameter:
 * s: Parameter
 * pos: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t parseFour(const string& s, size_t pos) {
    return static_cast<uint64_t>((s[pos] - '0') * 1000 + (s[pos + 1] - '0') * 100 + (s[pos + 2] - '0') * 10 + (s[pos + 3] - '0'));
}

/**
 * Wandelt einen Zeitstempel in einen sortierbaren Schlüssel um.
 * Parameter:
 * ts: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t parseTimeKey(const string& ts) {
    if (isTimestampUsShort(ts)) {
        uint64_t month = parseTwo(ts, 0);
        uint64_t day = parseTwo(ts, 3);
        uint64_t year = parseTwo(ts, 6);
        uint64_t hour = parseTwo(ts, 9);
        uint64_t minute = parseTwo(ts, 12);
        uint64_t second = parseTwo(ts, 15);
        year += (year >= 70 ? 1900 : 2000);
        return year * 10000000000ULL + month * 100000000ULL + day * 1000000ULL + hour * 10000ULL + minute * 100ULL + second;
    }
    if (isTimestampDeLong(ts)) {
        uint64_t day = parseTwo(ts, 0);
        uint64_t month = parseTwo(ts, 3);
        uint64_t year = parseFour(ts, 6);
        uint64_t hour = parseTwo(ts, 11);
        uint64_t minute = parseTwo(ts, 14);
        uint64_t second = parseTwo(ts, 17);
        return year * 10000000000ULL + month * 100000000ULL + day * 1000000ULL + hour * 10000ULL + minute * 100ULL + second;
    }
    return 0;
}

/**
 * Parst ein Zeitargument in den internen Zeit-Key.
 * Parameter:
 * input: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t parseTimeArg(const string& input) {
    if (input.size() == 19 && input[4] == '-' && input[7] == '-') {
        uint64_t year = parseFour(input, 0);
        uint64_t month = parseTwo(input, 5);
        uint64_t day = parseTwo(input, 8);
        uint64_t hour = parseTwo(input, 11);
        uint64_t minute = parseTwo(input, 14);
        uint64_t second = parseTwo(input, 17);
        return year * 10000000000ULL + month * 100000000ULL + day * 1000000ULL + hour * 10000ULL + minute * 100ULL + second;
    }
    return parseTimeKey(input);
}

/**
 * Escaped einen String für JSON-Ausgabe.
 * Parameter:
 * input: Parameter
 * Rückgabewert: string
 */
string jsonEscape(const string& input) {
    string out;
    out.reserve(input.size() + 16);
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    ostringstream oss;
                    oss << "\\u" << hex << setw(4) << setfill('0') << static_cast<int>(c);
                    out += oss.str();
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

/**
 * Parst den Kopf einer Pipe-Logzeile.
 * Parameter:
 * line: Parameter
 * record: Parameter
 * Rückgabewert: bool
 */
bool parsePipeRecordHeader(const string& line, Record& record) {
    size_t p1 = line.find('|');
    if (p1 == string::npos) return false;
    size_t p2 = line.find('|', p1 + 1);
    if (p2 == string::npos) return false;
    size_t p3 = line.find('|', p2 + 1);
    if (p3 == string::npos) return false;
    size_t p4 = line.find('|', p3 + 1);
    if (p4 == string::npos) return false;

    record.zeitstempel = trim(string_view(line).substr(0, p1));
    if (!isRecordStart(record.zeitstempel)) return false;
    record.timeKey = parseTimeKey(record.zeitstempel);
    record.objektId = trim(string_view(line).substr(p1 + 1, p2 - p1 - 1));
    record.typ = trim(string_view(line).substr(p2 + 1, p3 - p2 - 1));
    record.sender = trim(string_view(line).substr(p3 + 1, p4 - p3 - 1));
    record.meldung = trim(string_view(line).substr(p4 + 1));
    return true;
}

/**
 * Prüft einen Record gegen den Zeitbereichsfilter.
 * Parameter:
 * record: Parameter
 * f: Parameter
 * Rückgabewert: bool
 */
bool matchesTimeRange(const RecordMeta& record, const Filters& f) {
    if (f.timeFrom != 0 && record.timeKey < f.timeFrom) return false;
    if (f.timeTo != 0 && record.timeKey > f.timeTo) return false;
    return true;
}

/**
 * Wandelt den Multiline-Modus in Text um.
 * Parameter:
 * mode: Parameter
 * Rückgabewert: string
 */
string multilineModeToString(MultiLineMode mode) {
    switch (mode) {
        case MultiLineMode::On: return "on";
        case MultiLineMode::Off: return "off";
        case MultiLineMode::Pass: return "pass";
        case MultiLineMode::Ignore: return "ignore";
    }
    return "on";
}

/**
 * Prüft, ob aktive Filter gesetzt sind.
 * Parameter:
 * f: Parameter
 * Rückgabewert: bool
 */
bool hasActiveFilters(const Filters& f) {
    return !f.objectIds.empty() || !f.types.empty() || !f.senders.empty() || !f.text.empty() || f.timeFrom != 0 || f.timeTo != 0;
}

/**
 * Berechnet den FNV-1a-Hash eines Strings.
 * Parameter:
 * s: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t fnv1a64(const string& s) {
    uint64_t hash = 1469598103934665603ULL;
    for (unsigned char c : s) {
        hash ^= static_cast<uint64_t>(c);
        hash *= 1099511628211ULL;
    }
    return hash;
}

/**
 * Baut die Signatur für einen Filtersatz auf.
 * Parameter:
 * options: Parameter
 * Rückgabewert: string
 */
string buildFilterSignature(const Options& options) {
    ostringstream oss;
    oss << "v10\n";
    oss << "file=" << options.file << '\n';
    oss << "multiline=" << multilineModeToString(options.multilineMode) << '\n';
    oss << "text=" << options.filters.text << '\n';
    oss << "timeFrom=" << options.filters.timeFrom << '\n';
    oss << "timeTo=" << options.filters.timeTo << '\n';
    auto appendSet = [&](const char* name, const set<string>& vals) {
        oss << name << '=';
        bool first = true;
        for (const auto& v : vals) {
            if (!first) oss << ',';
            first = false;
            oss << v;
        }
        oss << '\n';
    };
    appendSet("objectIds", options.filters.objectIds);
    appendSet("types", options.filters.types);
    appendSet("senders", options.filters.senders);
    return oss.str();
}

/**
 * Liefert den Standardpfad der Indexdatei.
 * Parameter:
 * options: Parameter
 * Rückgabewert: string
 */
string defaultIndexPath(const Options& options) {
    ScopedProfile _profile(__func__);
    if (!options.indexFile.empty()) return options.indexFile;
    auto paths = cache_storage::resolvePaths(options.file);
    cache_storage::touchSourceMeta(paths);
    return paths.indexFile.string();
}

/**
 * Baut den Pfad für den Query-Cache auf.
 * Parameter:
 * options: Parameter
 * Rückgabewert: string
 */
string buildQueryCachePath(const Options& options) {
    ScopedProfile _profile(__func__);
    auto paths = cache_storage::resolvePaths(options.file);
    cache_storage::touchSourceMeta(paths);
    return cache_storage::buildQueryCachePath(options.file, buildFilterSignature(options));
}

/**
 * Liest Dateigröße und Änderungszeit.
 * Parameter:
 * path: Parameter
 * sizeOut: Parameter
 * mtimeOut: Parameter
 * Rückgabewert: bool
 */
bool getFileInfoSimple(const string& path, uint64_t& sizeOut, uint64_t& mtimeOut) {
    error_code ec;
    auto size = fs::file_size(path, ec);
    if (ec) return false;
    auto ftime = fs::last_write_time(path, ec);
    if (ec) return false;
    auto sctp = chrono::time_point_cast<chrono::system_clock::duration>(
        ftime - fs::file_time_type::clock::now() + chrono::system_clock::now());
    auto secs = chrono::duration_cast<chrono::seconds>(sctp.time_since_epoch()).count();
    sizeOut = static_cast<uint64_t>(size);
    mtimeOut = static_cast<uint64_t>(secs);
    return true;
}

/**
 * Schreibt einen Vektor roh in einen Binärstream.
 * Parameter:
 * out: Parameter
 * v: Parameter
 * Rückgabewert: bool
 */
template <typename T>
bool writeVectorRaw(ofstream& out, const vector<T>& v) {
    uint64_t size = static_cast<uint64_t>(v.size());
    out.write(reinterpret_cast<const char*>(&size), sizeof(size));
    if (!out) return false;
    if (!v.empty()) out.write(reinterpret_cast<const char*>(v.data()), static_cast<streamsize>(v.size() * sizeof(T)));
    return out.good();
}

/**
 * Liest einen Vektor roh aus einem Binärstream.
 * Parameter:
 * in: Parameter
 * v: Parameter
 * Rückgabewert: bool
 */
template <typename T>
bool readVectorRaw(ifstream& in, vector<T>& v) {
    uint64_t size = 0;
    in.read(reinterpret_cast<char*>(&size), sizeof(size));
    if (!in) return false;
    v.resize(static_cast<size_t>(size));
    if (!v.empty()) in.read(reinterpret_cast<char*>(v.data()), static_cast<streamsize>(v.size() * sizeof(T)));
    return in.good();
}

/**
 * Schreibt einen String in einen Binärstream.
 * Parameter:
 * out: Parameter
 * s: Parameter
 * Rückgabewert: bool
 */
bool writeString(ofstream& out, const string& s) {
    uint64_t size = static_cast<uint64_t>(s.size());
    out.write(reinterpret_cast<const char*>(&size), sizeof(size));
    if (!out) return false;
    if (!s.empty()) out.write(s.data(), static_cast<streamsize>(s.size()));
    return out.good();
}

/**
 * Liest einen String aus einem Binärstream.
 * Parameter:
 * in: Parameter
 * s: Parameter
 * Rückgabewert: bool
 */
bool readString(ifstream& in, string& s) {
    uint64_t size = 0;
    in.read(reinterpret_cast<char*>(&size), sizeof(size));
    if (!in) return false;
    s.assign(static_cast<size_t>(size), '\0');
    if (size != 0) in.read(s.data(), static_cast<streamsize>(size));
    return in.good();
}

/**
 * Schreibt ein Dictionary in einen Binärstream.
 * Parameter:
 * out: Parameter
 * dict: Parameter
 * Rückgabewert: bool
 */
bool writeDictionary(ofstream& out, const vector<DictEntry>& dict) {
    uint64_t n = static_cast<uint64_t>(dict.size());
    out.write(reinterpret_cast<const char*>(&n), sizeof(n));
    if (!out) return false;
    for (const auto& e : dict) {
        if (!writeString(out, e.value)) return false;
        out.write(reinterpret_cast<const char*>(&e.count), sizeof(e.count));
        if (!out) return false;
    }
    return true;
}

/**
 * Liest ein Dictionary aus einem Binärstream.
 * Parameter:
 * in: Parameter
 * dict: Parameter
 * Rückgabewert: bool
 */
bool readDictionary(ifstream& in, vector<DictEntry>& dict) {
    uint64_t n = 0;
    in.read(reinterpret_cast<char*>(&n), sizeof(n));
    if (!in) return false;
    dict.resize(static_cast<size_t>(n));
    for (auto& e : dict) {
        if (!readString(in, e.value)) return false;
        in.read(reinterpret_cast<char*>(&e.count), sizeof(e.count));
        if (!in) return false;
    }
    return true;
}

/**
 * Schreibt Posting-Listen in einen Binärstream.
 * Parameter:
 * out: Parameter
 * postings: Parameter
 * Rückgabewert: bool
 */
bool writePostings(ofstream& out, const vector<vector<uint32_t>>& postings) {
    uint64_t groups = static_cast<uint64_t>(postings.size());
    out.write(reinterpret_cast<const char*>(&groups), sizeof(groups));
    if (!out) return false;
    for (const auto& group : postings) {
        if (!writeVectorRaw(out, group)) return false;
    }
    return true;
}

/**
 * Liest Posting-Listen aus einem Binärstream.
 * Parameter:
 * in: Parameter
 * postings: Parameter
 * Rückgabewert: bool
 */
bool readPostings(ifstream& in, vector<vector<uint32_t>>& postings) {
    uint64_t groups = 0;
    in.read(reinterpret_cast<char*>(&groups), sizeof(groups));
    if (!in) return false;
    postings.resize(static_cast<size_t>(groups));
    for (auto& group : postings) {
        if (!readVectorRaw(in, group)) return false;
    }
    return true;
}

/**
 * Schreibt Pair-Count-Daten in einen Binärstream.
 * Parameter:
 * out: Parameter
 * rows: Parameter
 * Rückgabewert: bool
 */
bool writePairCounts(ofstream& out, const vector<vector<PairCountEntry>>& rows) {
    uint64_t groups = static_cast<uint64_t>(rows.size());
    out.write(reinterpret_cast<const char*>(&groups), sizeof(groups));
    if (!out) return false;
    for (const auto& row : rows) {
        if (!writeVectorRaw(out, row)) return false;
    }
    return true;
}

/**
 * Liest Pair-Count-Daten aus einem Binärstream.
 * Parameter:
 * in: Parameter
 * rows: Parameter
 * Rückgabewert: bool
 */
bool readPairCounts(ifstream& in, vector<vector<PairCountEntry>>& rows) {
    uint64_t groups = 0;
    in.read(reinterpret_cast<char*>(&groups), sizeof(groups));
    if (!in) return false;
    rows.resize(static_cast<size_t>(groups));
    for (auto& row : rows) {
        if (!readVectorRaw(in, row)) return false;
    }
    return true;
}


/**
 * Liefert die aktuelle Schreibposition im Stream.
 * Parameter:
 * out: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t currentOutputOffset(ofstream& out) {
    return static_cast<uint64_t>(out.tellp());
}

/**
 * Liefert die aktuelle Leseposition im Stream.
 * Parameter:
 * in: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t currentInputOffset(ifstream& in) {
    return static_cast<uint64_t>(in.tellg());
}

/**
 * Überspringt einen String im Binärstream.
 * Parameter:
 * in: Parameter
 * Rückgabewert: bool
 */
bool skipString(ifstream& in) {
    uint64_t size = 0;
    in.read(reinterpret_cast<char*>(&size), sizeof(size));
    if (!in) return false;
    if (size != 0) in.seekg(static_cast<streamoff>(size), ios::cur);
    return in.good();
}

/**
 * Überspringt ein Dictionary im Binärstream.
 * Parameter:
 * in: Parameter
 * outCount: Parameter
 * Rückgabewert: bool
 */
bool skipDictionary(ifstream& in, uint64_t* outCount = nullptr) {
    uint64_t n = 0;
    in.read(reinterpret_cast<char*>(&n), sizeof(n));
    if (!in) return false;
    if (outCount) *outCount = n;
    for (uint64_t i = 0; i < n; ++i) {
        if (!skipString(in)) return false;
        uint32_t count = 0;
        in.read(reinterpret_cast<char*>(&count), sizeof(count));
        if (!in) return false;
    }
    return true;
}

/**
 * Überspringt einen Rohvektor im Binärstream.
 * Parameter:
 * in: Parameter
 * outCount: Parameter
 * elemSize: Parameter
 * Rückgabewert: bool
 */
bool skipVectorRaw(ifstream& in, uint64_t* outCount = nullptr, uint64_t elemSize = 0) {
    uint64_t size = 0;
    in.read(reinterpret_cast<char*>(&size), sizeof(size));
    if (!in) return false;
    if (outCount) *outCount = size;
    if (size != 0 && elemSize != 0) {
        in.seekg(static_cast<streamoff>(size * elemSize), ios::cur);
    }
    return in.good();
}

/**
 * Überspringt Posting-Listen im Binärstream.
 * Parameter:
 * in: Parameter
 * Rückgabewert: bool
 */
bool skipPostings(ifstream& in) {
    uint64_t groups = 0;
    in.read(reinterpret_cast<char*>(&groups), sizeof(groups));
    if (!in) return false;
    for (uint64_t i = 0; i < groups; ++i) {
        if (!skipVectorRaw(in, nullptr, sizeof(uint32_t))) return false;
    }
    return true;
}

/**
 * Überspringt Pair-Count-Daten im Binärstream.
 * Parameter:
 * in: Parameter
 * Rückgabewert: bool
 */
bool skipPairCounts(ifstream& in) {
    uint64_t groups = 0;
    in.read(reinterpret_cast<char*>(&groups), sizeof(groups));
    if (!in) return false;
    for (uint64_t i = 0; i < groups; ++i) {
        if (!skipVectorRaw(in, nullptr, sizeof(PairCountEntry))) return false;
    }
    return true;
}

/**
 * Schreibt die Analysebasis im Format V3.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool writeAnalysisV3(const Options& options, const AnalysisData& data) {
    string path = defaultIndexPath(options);
    string temp = path + ".tmp";
    ofstream out(temp, ios::binary | ios::trunc);
    if (!out) return false;

    const char magic[8] = {'L','A','U','A','N','A','3','\0'};
    AnalysisHeader header;
    header.logSize = data.logSize;
    header.logMTime = data.logMTime;
    header.multilineMode = data.multilineMode;
    header.typeCount = static_cast<uint64_t>(data.types.size());
    header.senderCount = static_cast<uint64_t>(data.senders.size());
    header.objectIdCount = static_cast<uint64_t>(data.objectIds.size());
    header.recordCount = static_cast<uint64_t>(data.records.size());

    out.write(magic, sizeof(magic));
    out.write(reinterpret_cast<const char*>(&header.logSize), sizeof(header.logSize));
    out.write(reinterpret_cast<const char*>(&header.logMTime), sizeof(header.logMTime));
    if (!writeString(out, header.multilineMode)) return false;
    out.write(reinterpret_cast<const char*>(&header.typeCount), sizeof(header.typeCount));
    out.write(reinterpret_cast<const char*>(&header.senderCount), sizeof(header.senderCount));
    out.write(reinterpret_cast<const char*>(&header.objectIdCount), sizeof(header.objectIdCount));
    out.write(reinterpret_cast<const char*>(&header.recordCount), sizeof(header.recordCount));

    const streampos offsetsPos = out.tellp();
    array<uint64_t, 9> offsets = {0,0,0,0,0,0,0,0,0};
    out.write(reinterpret_cast<const char*>(offsets.data()), static_cast<streamsize>(offsets.size() * sizeof(uint64_t)));
    if (!out) return false;

    offsets[0] = currentOutputOffset(out);
    if (!writeDictionary(out, data.types)) return false;

    offsets[1] = currentOutputOffset(out);
    if (!writeDictionary(out, data.senders)) return false;

    offsets[2] = currentOutputOffset(out);
    if (!writeDictionary(out, data.objectIds)) return false;

    offsets[3] = currentOutputOffset(out);
    if (!writeVectorRaw(out, data.records)) return false;

    offsets[4] = currentOutputOffset(out);
    if (!writePostings(out, data.typePostings)) return false;

    offsets[5] = currentOutputOffset(out);
    if (!writePostings(out, data.senderPostings)) return false;

    offsets[6] = currentOutputOffset(out);
    if (!writePostings(out, data.objectIdPostings)) return false;

    offsets[7] = currentOutputOffset(out);
    if (!writePairCounts(out, data.typeToSenderCounts)) return false;

    offsets[8] = currentOutputOffset(out);
    if (!writePairCounts(out, data.senderToTypeCounts)) return false;

    out.seekp(offsetsPos);
    out.write(reinterpret_cast<const char*>(offsets.data()), static_cast<streamsize>(offsets.size() * sizeof(uint64_t)));
    out.close();
    if (!out) return false;

    error_code ec;
    fs::rename(temp, path, ec);
    if (ec) {
        fs::remove(path, ec);
        ec.clear();
        fs::rename(temp, path, ec);
    }
    if (ec) {
        fs::remove(temp, ec);
        return false;
    }
    return true;
}

/**
 * Lädt nur den Header einer V3-Analysebasis.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * Rückgabewert: bool
 */
bool loadAnalysisHeaderOnlyV3(const Options& options, AnalysisHeader& header) {
    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;

    char magic[8] = {};
    in.read(magic, sizeof(magic));
    if (!in || string(magic, 7) != "LAUANA3") return false;

    in.read(reinterpret_cast<char*>(&header.logSize), sizeof(header.logSize));
    in.read(reinterpret_cast<char*>(&header.logMTime), sizeof(header.logMTime));
    if (!in) return false;
    if (!readString(in, header.multilineMode)) return false;
    in.read(reinterpret_cast<char*>(&header.typeCount), sizeof(header.typeCount));
    in.read(reinterpret_cast<char*>(&header.senderCount), sizeof(header.senderCount));
    in.read(reinterpret_cast<char*>(&header.objectIdCount), sizeof(header.objectIdCount));
    in.read(reinterpret_cast<char*>(&header.recordCount), sizeof(header.recordCount));
    if (!in) return false;

    in.read(reinterpret_cast<char*>(&header.typesOffset), sizeof(header.typesOffset));
    in.read(reinterpret_cast<char*>(&header.sendersOffset), sizeof(header.sendersOffset));
    in.read(reinterpret_cast<char*>(&header.objectIdsOffset), sizeof(header.objectIdsOffset));
    in.read(reinterpret_cast<char*>(&header.recordsOffset), sizeof(header.recordsOffset));
    in.read(reinterpret_cast<char*>(&header.typePostingsOffset), sizeof(header.typePostingsOffset));
    in.read(reinterpret_cast<char*>(&header.senderPostingsOffset), sizeof(header.senderPostingsOffset));
    in.read(reinterpret_cast<char*>(&header.objectIdPostingsOffset), sizeof(header.objectIdPostingsOffset));
    in.read(reinterpret_cast<char*>(&header.typeSenderCountsOffset), sizeof(header.typeSenderCountsOffset));
    in.read(reinterpret_cast<char*>(&header.senderTypeCountsOffset), sizeof(header.senderTypeCountsOffset));
    if (!in) return false;

    uint64_t currentSize = 0, currentMTime = 0;
    if (!getFileInfoSimple(options.file, currentSize, currentMTime)) return false;
    if (currentSize < header.logSize) return false;
    if (header.multilineMode != multilineModeToString(options.multilineMode)) return false;
    return true;
}

/**
 * Lädt nur den Header einer V2-Analysebasis.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * Rückgabewert: bool
 */
bool loadAnalysisHeaderOnlyV2(const Options& options, AnalysisHeader& header) {
    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;

    char magic[8] = {};
    in.read(magic, sizeof(magic));
    if (!in || string(magic, 7) != "LAUANA2") return false;

    in.read(reinterpret_cast<char*>(&header.logSize), sizeof(header.logSize));
    in.read(reinterpret_cast<char*>(&header.logMTime), sizeof(header.logMTime));
    if (!in) return false;
    if (!readString(in, header.multilineMode)) return false;
    in.read(reinterpret_cast<char*>(&header.typeCount), sizeof(header.typeCount));
    in.read(reinterpret_cast<char*>(&header.senderCount), sizeof(header.senderCount));
    in.read(reinterpret_cast<char*>(&header.objectIdCount), sizeof(header.objectIdCount));
    in.read(reinterpret_cast<char*>(&header.recordCount), sizeof(header.recordCount));
    if (!in) return false;

    in.read(reinterpret_cast<char*>(&header.typesOffset), sizeof(header.typesOffset));
    in.read(reinterpret_cast<char*>(&header.sendersOffset), sizeof(header.sendersOffset));
    in.read(reinterpret_cast<char*>(&header.objectIdsOffset), sizeof(header.objectIdsOffset));
    in.read(reinterpret_cast<char*>(&header.recordsOffset), sizeof(header.recordsOffset));
    in.read(reinterpret_cast<char*>(&header.typePostingsOffset), sizeof(header.typePostingsOffset));
    in.read(reinterpret_cast<char*>(&header.senderPostingsOffset), sizeof(header.senderPostingsOffset));
    in.read(reinterpret_cast<char*>(&header.objectIdPostingsOffset), sizeof(header.objectIdPostingsOffset));
    if (!in) return false;

    uint64_t currentSize = 0, currentMTime = 0;
    if (!getFileInfoSimple(options.file, currentSize, currentMTime)) return false;
    if (currentSize < header.logSize) return false;
    if (header.multilineMode != multilineModeToString(options.multilineMode)) return false;
    return true;
}

/**
 * Lädt eine Analysebasis im Format V1.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool loadAnalysisV1(const Options& options, AnalysisData& data) {
    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;
    char magic[8] = {};
    in.read(magic, sizeof(magic));
    if (!in || string(magic, 7) != "LAUANA1") return false;
    in.read(reinterpret_cast<char*>(&data.logSize), sizeof(data.logSize));
    in.read(reinterpret_cast<char*>(&data.logMTime), sizeof(data.logMTime));
    if (!in) return false;
    if (!readString(in, data.multilineMode)) return false;
    uint64_t currentSize = 0, currentMTime = 0;
    if (!getFileInfoSimple(options.file, currentSize, currentMTime)) return false;
    if (currentSize < data.logSize) return false;
    if (data.multilineMode != multilineModeToString(options.multilineMode)) return false;
    if (!readDictionary(in, data.types)) return false;
    if (!readDictionary(in, data.senders)) return false;
    if (!readDictionary(in, data.objectIds)) return false;
    if (!readVectorRaw(in, data.records)) return false;
    if (!readPostings(in, data.typePostings)) return false;
    if (!readPostings(in, data.senderPostings)) return false;
    if (!readPostings(in, data.objectIdPostings)) return false;
    return true;
}

/**
 * Lädt eine Analysebasis im Format V3.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool loadAnalysisV3(const Options& options, AnalysisData& data) {
    AnalysisHeader header;
    if (!loadAnalysisHeaderOnlyV3(options, header)) return false;

    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;

    data.logSize = header.logSize;
    data.logMTime = header.logMTime;
    data.multilineMode = header.multilineMode;

    in.seekg(static_cast<streamoff>(header.typesOffset), ios::beg);
    if (!in) return false;
    if (!readDictionary(in, data.types)) return false;

    in.seekg(static_cast<streamoff>(header.sendersOffset), ios::beg);
    if (!in) return false;
    if (!readDictionary(in, data.senders)) return false;

    in.seekg(static_cast<streamoff>(header.objectIdsOffset), ios::beg);
    if (!in) return false;
    if (!readDictionary(in, data.objectIds)) return false;

    in.seekg(static_cast<streamoff>(header.recordsOffset), ios::beg);
    if (!in) return false;
    if (!readVectorRaw(in, data.records)) return false;

    in.seekg(static_cast<streamoff>(header.typePostingsOffset), ios::beg);
    if (!in) return false;
    if (!readPostings(in, data.typePostings)) return false;

    in.seekg(static_cast<streamoff>(header.senderPostingsOffset), ios::beg);
    if (!in) return false;
    if (!readPostings(in, data.senderPostings)) return false;

    in.seekg(static_cast<streamoff>(header.objectIdPostingsOffset), ios::beg);
    if (!in) return false;
    if (!readPostings(in, data.objectIdPostings)) return false;

    in.seekg(static_cast<streamoff>(header.typeSenderCountsOffset), ios::beg);
    if (!in) return false;
    if (!readPairCounts(in, data.typeToSenderCounts)) return false;

    in.seekg(static_cast<streamoff>(header.senderTypeCountsOffset), ios::beg);
    if (!in) return false;
    if (!readPairCounts(in, data.senderToTypeCounts)) return false;

    return true;
}

/**
 * Lädt eine Analysebasis im Format V2.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool loadAnalysisV2(const Options& options, AnalysisData& data) {
    AnalysisHeader header;
    if (!loadAnalysisHeaderOnlyV2(options, header)) return false;

    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;

    data.logSize = header.logSize;
    data.logMTime = header.logMTime;
    data.multilineMode = header.multilineMode;

    in.seekg(static_cast<streamoff>(header.typesOffset), ios::beg);
    if (!in) return false;
    if (!readDictionary(in, data.types)) return false;

    in.seekg(static_cast<streamoff>(header.sendersOffset), ios::beg);
    if (!in) return false;
    if (!readDictionary(in, data.senders)) return false;

    in.seekg(static_cast<streamoff>(header.objectIdsOffset), ios::beg);
    if (!in) return false;
    if (!readDictionary(in, data.objectIds)) return false;

    in.seekg(static_cast<streamoff>(header.recordsOffset), ios::beg);
    if (!in) return false;
    if (!readVectorRaw(in, data.records)) return false;

    in.seekg(static_cast<streamoff>(header.typePostingsOffset), ios::beg);
    if (!in) return false;
    if (!readPostings(in, data.typePostings)) return false;

    in.seekg(static_cast<streamoff>(header.senderPostingsOffset), ios::beg);
    if (!in) return false;
    if (!readPostings(in, data.senderPostings)) return false;

    in.seekg(static_cast<streamoff>(header.objectIdPostingsOffset), ios::beg);
    if (!in) return false;
    if (!readPostings(in, data.objectIdPostings)) return false;

    return true;
}

/**
 * Lädt nur Headerdaten einer Analysebasis.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * Rückgabewert: bool
 */
bool loadAnalysisHeaderOnly(const Options& options, AnalysisHeader& header) {
    ScopedProfile _profile(__func__);
    if (loadAnalysisHeaderOnlyV3(options, header)) return true;
    if (loadAnalysisHeaderOnlyV2(options, header)) return true;

    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;
    char magic[8] = {};
    in.read(magic, sizeof(magic));
    if (!in || string(magic, 7) != "LAUANA1") return false;

    in.read(reinterpret_cast<char*>(&header.logSize), sizeof(header.logSize));
    in.read(reinterpret_cast<char*>(&header.logMTime), sizeof(header.logMTime));
    if (!in) return false;
    if (!readString(in, header.multilineMode)) return false;

    uint64_t currentSize = 0, currentMTime = 0;
    if (!getFileInfoSimple(options.file, currentSize, currentMTime)) return false;
    if (currentSize < header.logSize) return false;
    if (header.multilineMode != multilineModeToString(options.multilineMode)) return false;

    if (!skipDictionary(in, &header.typeCount)) return false;
    if (!skipDictionary(in, &header.senderCount)) return false;
    if (!skipDictionary(in, &header.objectIdCount)) return false;
    if (!skipVectorRaw(in, &header.recordCount, sizeof(RecordMeta))) return false;
    return true;
}

/**
 * Schreibt die Analysebasis in das aktuelle Format.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool writeAnalysis(const Options& options, const AnalysisData& data) {
    ScopedProfile _profile(__func__);
    return writeAnalysisV3(options, data);
}

/**
 * Lädt die Analysebasis mit Versionsfallback.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool loadAnalysis(const Options& options, AnalysisData& data) {
    ScopedProfile _profile(__func__);
    if (loadAnalysisV3(options, data)) return true;
    if (loadAnalysisV2(options, data)) return true;
    data = {};
    return loadAnalysisV1(options, data);
}
vector<uint32_t> intersectSorted(const vector<uint32_t>& a, const vector<uint32_t>& b);
vector<uint32_t> allRecordIds(uint32_t n);
bool loadQueryCache(const Options& options, QueryCache& cache);
bool writeQueryCache(const Options& options, const QueryCache& cache);



/**
 * Prüft auf einfachen Posting-Only-Filter.
 * Parameter:
 * f: Parameter
 * Rückgabewert: bool
 */
bool isSimplePostingOnlyFilter(const Filters& f) {
    return f.text.empty() && f.timeFrom == 0 && f.timeTo == 0;
}

/**
 * Lädt ein Dictionary an einem Offset.
 * Parameter:
 * in: Parameter
 * offset: Parameter
 * dict: Parameter
 * Rückgabewert: bool
 */
bool loadDictionaryAt(ifstream& in, uint64_t offset, vector<DictEntry>& dict) {
    in.clear();
    in.seekg(static_cast<streamoff>(offset), ios::beg);
    if (!in) return false;
    return readDictionary(in, dict);
}

/**
 * Lädt und vereinigt ausgewählte Posting-Listen.
 * Parameter:
 * in: Parameter
 * sectionOffset: Parameter
 * requestedIndices: Parameter
 * out: Parameter
 * Rückgabewert: bool
 */
bool loadPostingUnionAt(ifstream& in, uint64_t sectionOffset, const vector<uint32_t>& requestedIndices, vector<uint32_t>& out) {
    out.clear();
    if (requestedIndices.empty()) return true;
    vector<uint32_t> targets = requestedIndices;
    sort(targets.begin(), targets.end());
    targets.erase(unique(targets.begin(), targets.end()), targets.end());

    in.clear();
    in.seekg(static_cast<streamoff>(sectionOffset), ios::beg);
    if (!in) return false;

    uint64_t groups = 0;
    in.read(reinterpret_cast<char*>(&groups), sizeof(groups));
    if (!in) return false;

    size_t nextTargetPos = 0;
    vector<uint32_t> merged;
    for (uint64_t i = 0; i < groups; ++i) {
        uint64_t size = 0;
        in.read(reinterpret_cast<char*>(&size), sizeof(size));
        if (!in) return false;

        const bool wanted = nextTargetPos < targets.size() && targets[nextTargetPos] == i;
        if (wanted) {
            const size_t oldSize = merged.size();
            merged.resize(oldSize + static_cast<size_t>(size));
            if (size != 0) {
                in.read(reinterpret_cast<char*>(merged.data() + oldSize), static_cast<streamsize>(size * sizeof(uint32_t)));
                if (!in) return false;
            }
            ++nextTargetPos;
        } else {
            if (size != 0) in.seekg(static_cast<streamoff>(size * sizeof(uint32_t)), ios::cur);
            if (!in) return false;
        }
    }

    sort(merged.begin(), merged.end());
    merged.erase(unique(merged.begin(), merged.end()), merged.end());
    out.swap(merged);
    return true;
}

/**
 * Ermittelt Posting-Indizes zu ausgewählten Werten.
 * Parameter:
 * dict: Parameter
 * selected: Parameter
 * indices: Parameter
 * Rückgabewert: bool
 */
bool findPostingIndicesForValues(const vector<DictEntry>& dict, const set<string>& selected, vector<uint32_t>& indices) {
    indices.clear();
    for (const auto& value : selected) {
        auto it = find_if(dict.begin(), dict.end(), [&](const DictEntry& e) { return e.value == value; });
        if (it == dict.end()) {
            indices.clear();
            return false;
        }
        indices.push_back(static_cast<uint32_t>(distance(dict.begin(), it)));
    }
    return true;
}

/**
 * Baut Hit-IDs für einfache Filter auf.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * hitIds: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool buildHitIdsSimpleV2(const Options& options, const AnalysisHeader& header, vector<uint32_t>& hitIds, string& error) {
    ScopedProfile _profile(__func__);
    hitIds.clear();
    error.clear();

    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) {
        error = "Indexdatei konnte nicht gelesen werden.";
        return false;
    }

    bool initialized = false;
    vector<uint32_t> current;

    auto applyDimension = [&](const set<string>& selected, uint64_t dictOffset, uint64_t postingsOffset) -> bool {
        if (selected.empty()) return true;
        vector<DictEntry> dict;
        if (!loadDictionaryAt(in, dictOffset, dict)) return false;
        vector<uint32_t> indices;
        if (!findPostingIndicesForValues(dict, selected, indices)) {
            hitIds.clear();
            initialized = true;
            return true;
        }
        vector<uint32_t> unioned;
        if (!loadPostingUnionAt(in, postingsOffset, indices, unioned)) return false;
        if (!initialized) {
            hitIds = std::move(unioned);
            initialized = true;
        } else {
            hitIds = intersectSorted(hitIds, unioned);
        }
        return true;
    };

    if (!applyDimension(options.filters.types, header.typesOffset, header.typePostingsOffset)) {
        error = "Typ-Filter konnten nicht geladen werden.";
        return false;
    }
    if (initialized && hitIds.empty()) return true;

    if (!applyDimension(options.filters.senders, header.sendersOffset, header.senderPostingsOffset)) {
        error = "Sender-Filter konnten nicht geladen werden.";
        return false;
    }
    if (initialized && hitIds.empty()) return true;

    if (!applyDimension(options.filters.objectIds, header.objectIdsOffset, header.objectIdPostingsOffset)) {
        error = "ObjektId-Filter konnten nicht geladen werden.";
        return false;
    }
    if (initialized && hitIds.empty()) return true;

    if (!initialized) hitIds = allRecordIds(static_cast<uint32_t>(header.recordCount));
    return true;
}

/**
 * Lädt oder baut einen einfachen Query-Cache.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * cache: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool buildOrLoadSimpleQueryCacheV2(const Options& options, const AnalysisHeader& header, QueryCache& cache, string& error) {
    ScopedProfile _profile(__func__);
    if (loadQueryCache(options, cache)) return true;
    cache = {};
    cache.signature = buildFilterSignature(options);
    if (!buildHitIdsSimpleV2(options, header, cache.hitIds, error)) return false;
    if (!getFileInfoSimple(options.file, cache.logSize, cache.logMTime)) {
        error = "Datei konnte nicht gelesen werden.";
        return false;
    }
    if (!writeQueryCache(options, cache)) {
        // non-fatal
    }
    return true;
}



/**
 * Prüft Posting-Filter unter Auslassung einer Dimension.
 * Parameter:
 * f: Parameter
 * skipDim: Parameter
 * Rückgabewert: bool
 */
bool hasPostingFiltersExcluding(const Filters& f, FacetDimension skipDim) {
    if (skipDim != FacetDimension::Type && !f.types.empty()) return true;
    if (skipDim != FacetDimension::Sender && !f.senders.empty()) return true;
    if (skipDim != FacetDimension::ObjectId && !f.objectIds.empty()) return true;
    return false;
}

/**
 * Baut Hit-IDs unter Auslassung einer Facet-Dimension.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * skipDim: Parameter
 * hitIds: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool buildHitIdsSimpleV2SkipDim(const Options& options, const AnalysisHeader& header, FacetDimension skipDim, vector<uint32_t>& hitIds, string& error) {
    ScopedProfile _profile(__func__);
    hitIds.clear();
    error.clear();

    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) {
        error = "Indexdatei konnte nicht gelesen werden.";
        return false;
    }

    bool initialized = false;

    auto applyDimension = [&](FacetDimension dim, const set<string>& selected, uint64_t dictOffset, uint64_t postingsOffset) -> bool {
        if (dim == skipDim || selected.empty()) return true;
        vector<DictEntry> dict;
        if (!loadDictionaryAt(in, dictOffset, dict)) return false;
        vector<uint32_t> indices;
        if (!findPostingIndicesForValues(dict, selected, indices)) {
            hitIds.clear();
            initialized = true;
            return true;
        }
        vector<uint32_t> unioned;
        if (!loadPostingUnionAt(in, postingsOffset, indices, unioned)) return false;
        if (!initialized) {
            hitIds = std::move(unioned);
            initialized = true;
        } else {
            hitIds = intersectSorted(hitIds, unioned);
        }
        return true;
    };

    if (!applyDimension(FacetDimension::Type, options.filters.types, header.typesOffset, header.typePostingsOffset)) {
        error = "Typ-Filter konnten nicht geladen werden.";
        return false;
    }
    if (initialized && hitIds.empty()) return true;

    if (!applyDimension(FacetDimension::Sender, options.filters.senders, header.sendersOffset, header.senderPostingsOffset)) {
        error = "Sender-Filter konnten nicht geladen werden.";
        return false;
    }
    if (initialized && hitIds.empty()) return true;

    if (!applyDimension(FacetDimension::ObjectId, options.filters.objectIds, header.objectIdsOffset, header.objectIdPostingsOffset)) {
        error = "ObjektId-Filter konnten nicht geladen werden.";
        return false;
    }
    if (initialized && hitIds.empty()) return true;

    if (!initialized) hitIds = allRecordIds(static_cast<uint32_t>(header.recordCount));
    return true;
}

/**
 * Lädt Record-Metadaten für ausgewählte IDs.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * ids: Parameter
 * metas: Parameter
 * Rückgabewert: bool
 */
bool loadRecordMetasForIdsV2(const Options& options, const AnalysisHeader& header, const vector<uint32_t>& ids, vector<RecordMeta>& metas) {
    ScopedProfile _profile(__func__);
    metas.clear();
    if (ids.empty()) return true;

    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;

    const uint64_t base = header.recordsOffset + sizeof(uint64_t);
    metas.reserve(ids.size());

    for (uint32_t rid : ids) {
        if (rid >= header.recordCount) return false;
        RecordMeta meta{};
        const uint64_t pos = base + static_cast<uint64_t>(rid) * sizeof(RecordMeta);
        in.clear();
        in.seekg(static_cast<streamoff>(pos), ios::beg);
        if (!in) return false;
        in.read(reinterpret_cast<char*>(&meta), sizeof(meta));
        if (!in) return false;
        metas.push_back(meta);
    }
    return true;
}

/**
 * Füllt Zählwerte aus Record-Metadaten.
 * Parameter:
 * metas: Parameter
 * dim: Parameter
 * result: Parameter
 * Rückgabewert: void
 */
void fillCountsForDimensionFromMetas(const vector<RecordMeta>& metas, FacetDimension dim, StatsResult& result) {
    switch (dim) {
        case FacetDimension::Type:
            for (const auto& meta : metas) ++result.typeCounts[meta.typeId];
            break;
        case FacetDimension::Sender:
            for (const auto& meta : metas) ++result.senderCounts[meta.senderId];
            break;
        case FacetDimension::ObjectId:
            for (const auto& meta : metas) ++result.objectIdCounts[meta.objectIdId];
            break;
        case FacetDimension::None:
            break;
    }
}

/**
 * Löst ausgewählte Werte gegen Dictionary-IDs auf.
 * Parameter:
 * dict: Parameter
 * selected: Parameter
 * ids: Parameter
 * Rückgabewert: static bool
 */
static bool lookupDictIds(const vector<DictEntry>& dict, const set<string>& selected, vector<uint32_t>& ids) {
    ids.clear();
    for (const auto& value : selected) {
        auto it = find_if(dict.begin(), dict.end(), [&](const DictEntry& e) { return e.value == value; });
        if (it == dict.end()) {
            ids.clear();
            return false;
        }
        ids.push_back(static_cast<uint32_t>(distance(dict.begin(), it)));
    }
    return true;
}

/**
 * Akkumuliert Sparse-Count-Zeilen.
 * Parameter:
 * rows: Parameter
 * rowIds: Parameter
 * outCounts: Parameter
 * Rückgabewert: static void
 */
static void accumulateSparseRows(const vector<vector<PairCountEntry>>& rows, const vector<uint32_t>& rowIds, vector<uint64_t>& outCounts) {
    for (uint32_t rowId : rowIds) {
        if (rowId >= rows.size()) continue;
        for (const auto& e : rows[rowId]) {
            if (e.otherId < outCounts.size()) outCounts[e.otherId] += e.count;
        }
    }
}

/**
 * Summiert Sparse-Schnittmengen über Typ/Sender.
 * Parameter:
 * typeToSenderCounts: Parameter
 * typeIds: Parameter
 * senderIds: Parameter
 * Rückgabewert: static uint64_t
 */
static uint64_t sumSparseIntersections(const vector<vector<PairCountEntry>>& typeToSenderCounts, const vector<uint32_t>& typeIds, const vector<uint32_t>& senderIds) {
    if (typeIds.empty() || senderIds.empty()) return 0;
    vector<char> senderMask;
    uint32_t maxSenderId = 0;
    for (uint32_t id : senderIds) maxSenderId = max(maxSenderId, id);
    senderMask.assign(static_cast<size_t>(maxSenderId) + 1, 0);
    for (uint32_t id : senderIds) senderMask[id] = 1;
    uint64_t total = 0;
    for (uint32_t tid : typeIds) {
        if (tid >= typeToSenderCounts.size()) continue;
        for (const auto& e : typeToSenderCounts[tid]) {
            if (e.otherId < senderMask.size() && senderMask[e.otherId]) total += e.count;
        }
    }
    return total;
}

/**
 * Versucht Intersections direkt aus Pair-Counts zu füllen.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * data: Parameter
 * result: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool tryFillIntersectionsPairCountsV3(const Options& options, const AnalysisHeader& header, const AnalysisData& data, StatsResult& result, string& error) {
    ScopedProfile _profile(__func__);
    error.clear();
    if (!isSimplePostingOnlyFilter(options.filters)) return false;
    if (!options.filters.objectIds.empty()) return false;
    if (options.includeObjectIdFacets) return false;
    if (header.typeSenderCountsOffset == 0 || header.senderTypeCountsOffset == 0) return false;
    if (data.typeToSenderCounts.empty() || data.senderToTypeCounts.empty()) return false;

    result.total = 0;
    result.typeCounts.assign(data.types.size(), 0);
    result.senderCounts.assign(data.senders.size(), 0);
    result.objectIdCounts.assign(data.objectIds.size(), 0);

    vector<uint32_t> typeIds, senderIds;
    bool haveTypes = !options.filters.types.empty();
    bool haveSenders = !options.filters.senders.empty();
    if (haveTypes && !lookupDictIds(data.types, options.filters.types, typeIds)) return true;
    if (haveSenders && !lookupDictIds(data.senders, options.filters.senders, senderIds)) return true;

    if (haveSenders) {
        accumulateSparseRows(data.senderToTypeCounts, senderIds, result.typeCounts);
    } else {
        for (size_t i = 0; i < data.types.size(); ++i) result.typeCounts[i] = data.types[i].count;
    }

    if (haveTypes) {
        accumulateSparseRows(data.typeToSenderCounts, typeIds, result.senderCounts);
    } else {
        for (size_t i = 0; i < data.senders.size(); ++i) result.senderCounts[i] = data.senders[i].count;
    }

    if (haveTypes && haveSenders) {
        result.total = sumSparseIntersections(data.typeToSenderCounts, typeIds, senderIds);
    } else if (haveTypes) {
        for (uint32_t tid : typeIds) if (tid < data.types.size()) result.total += data.types[tid].count;
    } else if (haveSenders) {
        for (uint32_t sid : senderIds) if (sid < data.senders.size()) result.total += data.senders[sid].count;
    } else {
        result.total = data.records.size();
    }
    return true;
}

/**
 * Füllt Facet-Schnittmengen über einfache Hit-Listen.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * data: Parameter
 * result: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool fillIntersectionsSimpleV2(const Options& options, const AnalysisHeader& header, const AnalysisData& data, StatsResult& result, string& error) {
    ScopedProfile _profile(__func__);
    result.typeCounts.assign(data.types.size(), 0);
    result.senderCounts.assign(data.senders.size(), 0);
    result.objectIdCounts.assign(data.objectIds.size(), 0);

    auto handleDimension = [&](FacetDimension dim) -> bool {
        if (!hasPostingFiltersExcluding(options.filters, dim)) {
            switch (dim) {
                case FacetDimension::Type:
                    for (size_t i = 0; i < data.types.size(); ++i) result.typeCounts[i] = data.types[i].count;
                    break;
                case FacetDimension::Sender:
                    for (size_t i = 0; i < data.senders.size(); ++i) result.senderCounts[i] = data.senders[i].count;
                    break;
                case FacetDimension::ObjectId:
                    for (size_t i = 0; i < data.objectIds.size(); ++i) result.objectIdCounts[i] = data.objectIds[i].count;
                    break;
                case FacetDimension::None:
                    break;
            }
            return true;
        }

        vector<uint32_t> ids;
        if (!buildHitIdsSimpleV2SkipDim(options, header, dim, ids, error)) return false;
        if (!error.empty()) return false;
        if (ids.empty()) return true;

        vector<RecordMeta> metas;
        if (!loadRecordMetasForIdsV2(options, header, ids, metas)) {
            error = "Record-Metadaten konnten nicht geladen werden.";
            return false;
        }
        fillCountsForDimensionFromMetas(metas, dim, result);
        return true;
    };

    if (!handleDimension(FacetDimension::Type)) return false;
    if (!handleDimension(FacetDimension::Sender)) return false;
    if (options.includeObjectIdFacets) {
        if (!handleDimension(FacetDimension::ObjectId)) return false;
    }
    return true;
}

/**
 * Liest Record-Metadaten an einer ID.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * rid: Parameter
 * meta: Parameter
 * Rückgabewert: bool
 */
bool readRecordMetaAtV2(const Options& options, const AnalysisHeader& header, uint32_t rid, RecordMeta& meta) {
    ScopedProfile _profile(__func__);
    if (rid >= header.recordCount) return false;
    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;
    const uint64_t base = header.recordsOffset + sizeof(uint64_t);
    const uint64_t pos = base + static_cast<uint64_t>(rid) * sizeof(RecordMeta);
    in.seekg(static_cast<streamoff>(pos), ios::beg);
    if (!in) return false;
    in.read(reinterpret_cast<char*>(&meta), sizeof(meta));
    return in.good();
}

/**
 * Lädt nur die Dictionaries der Analysebasis.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool loadDictionariesOnlyV2(const Options& options, const AnalysisHeader& header, AnalysisData& data) {
    ScopedProfile _profile(__func__);
    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;
    data = {};
    data.logSize = header.logSize;
    data.logMTime = header.logMTime;
    data.multilineMode = header.multilineMode;
    if (!loadDictionaryAt(in, header.typesOffset, data.types)) return false;
    if (!loadDictionaryAt(in, header.sendersOffset, data.senders)) return false;
    if (!loadDictionaryAt(in, header.objectIdsOffset, data.objectIds)) return false;
    return true;
}

/**
 * Lädt Dictionaries und Pair-Counts der Analysebasis.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool loadDictionariesAndPairCountsV3(const Options& options, const AnalysisHeader& header, AnalysisData& data) {
    ScopedProfile _profile(__func__);
    if (!loadDictionariesOnlyV2(options, header, data)) return false;
    if (header.typeSenderCountsOffset == 0 || header.senderTypeCountsOffset == 0) return true;
    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;
    in.seekg(static_cast<streamoff>(header.typeSenderCountsOffset), ios::beg);
    if (!in) return false;
    if (!readPairCounts(in, data.typeToSenderCounts)) return false;
    in.seekg(static_cast<streamoff>(header.senderTypeCountsOffset), ios::beg);
    if (!in) return false;
    if (!readPairCounts(in, data.senderToTypeCounts)) return false;
    return true;
}

/**
 * Schreibt den Query-Cache.
 * Parameter:
 * options: Parameter
 * cache: Parameter
 * Rückgabewert: bool
 */
bool writeQueryCache(const Options& options, const QueryCache& cache) {
    ScopedProfile _profile(__func__);
    string path = buildQueryCachePath(options);
    ofstream out(path, ios::binary | ios::trunc);
    if (!out) return false;
    const char magic[8] = {'L','A','U','Q','R','Y','1','\0'};
    out.write(magic, sizeof(magic));
    out.write(reinterpret_cast<const char*>(&cache.logSize), sizeof(cache.logSize));
    out.write(reinterpret_cast<const char*>(&cache.logMTime), sizeof(cache.logMTime));
    if (!writeString(out, cache.signature)) return false;
    if (!writeVectorRaw(out, cache.hitIds)) return false;
    return out.good();
}

/**
 * Lädt den Query-Cache.
 * Parameter:
 * options: Parameter
 * cache: Parameter
 * Rückgabewert: bool
 */
bool loadQueryCache(const Options& options, QueryCache& cache) {
    ScopedProfile _profile(__func__);
    string path = buildQueryCachePath(options);
    ifstream in(path, ios::binary);
    if (!in) return false;
    char magic[8] = {};
    in.read(magic, sizeof(magic));
    if (!in || string(magic, 7) != "LAUQRY1") return false;
    in.read(reinterpret_cast<char*>(&cache.logSize), sizeof(cache.logSize));
    in.read(reinterpret_cast<char*>(&cache.logMTime), sizeof(cache.logMTime));
    if (!in) return false;
    if (!readString(in, cache.signature)) return false;
    uint64_t currentSize = 0, currentMTime = 0;
    if (!getFileInfoSimple(options.file, currentSize, currentMTime)) return false;
    if (cache.logSize != currentSize || cache.logMTime != currentMTime) return false;
    if (cache.signature != buildFilterSignature(options)) return false;
    return readVectorRaw(in, cache.hitIds);
}

/**
 * Parst einen Record aus einem Buffer.
 * Parameter:
 * buffer: Parameter
 * mode: Parameter
 * out: Parameter
 * Rückgabewert: bool
 */
bool parseRecordBuffer(const string& buffer, MultiLineMode mode, Record& out) {
    istringstream iss(buffer);
    string line;
    bool have = false;
    vector<string> continuation;
    while (getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        if (!have && isRecordStart(line)) {
            if (!parsePipeRecordHeader(line, out)) return false;
            have = true;
            continue;
        }
        switch (mode) {
            case MultiLineMode::On:
            case MultiLineMode::Pass:
                continuation.push_back(line);
                break;
            case MultiLineMode::Off:
            case MultiLineMode::Ignore:
                break;
        }
    }
    if (!have) return false;
    for (const auto& extra : continuation) {
        if (!out.meldung.empty()) out.meldung += '\n';
        out.meldung += extra;
    }
    return true;
}

/**
 * Liest einen Record über Bytebereich aus der Datei.
 * Parameter:
 * path: Parameter
 * start: Parameter
 * end: Parameter
 * mode: Parameter
 * out: Parameter
 * Rückgabewert: bool
 */
bool readRecordByRange(const string& path, uint64_t start, uint64_t end, MultiLineMode mode, Record& out) {
    ScopedProfile _profile("readRecordByRange");
    if (end <= start) return false;
    ifstream in(path, ios::binary);
    if (!in) return false;
    in.seekg(static_cast<streamoff>(start), ios::beg);
    if (!in) return false;
    string buffer(static_cast<size_t>(end - start), '\0');
    in.read(buffer.data(), static_cast<streamsize>(buffer.size()));
    if (!in) return false;
    out = {};
    out.startOffset = start;
    out.endOffset = end;
    return parseRecordBuffer(buffer, mode, out);
}

/**
 * Basisschnittstelle für Record-Verbraucher.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct RecordConsumer {
    virtual ~RecordConsumer() = default;
    virtual void onRecord(Record&& record) = 0;
};

/**
 * Parser für Logdateien und Multiline-Records.
 * Parameter: keine
 * Rückgabewert: keine
 */
class Parser {
public:
    Parser(const Options& options, RecordConsumer& consumer) : options_(options), consumer_(consumer) {}
    bool run() {
        ScopedProfile _profile("Parser::run");
        ifstream in(options_.file, ios::binary);
        if (!in) return false;
        string line;
        Record current;
        bool haveCurrent = false;
        uint64_t lineStart = 0;

        while (true) {
            lineStart = static_cast<uint64_t>(in.tellg());
            if (options_.useSnapshotRead && lineStart >= options_.snapshotSize) break;
            if (!getline(in, line)) break;
            uint64_t lineEnd;
            streampos p = in.tellg();
            if (p == streampos(-1)) {
                in.clear();
                in.seekg(0, ios::end);
                lineEnd = static_cast<uint64_t>(in.tellg());
            } else {
                lineEnd = static_cast<uint64_t>(p);
            }
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (options_.useSnapshotRead && lineEnd > options_.snapshotSize) break;

            if (isRecordStart(line)) {
                Record next;
                if (!parsePipeRecordHeader(line, next)) {
                    handleContinuation(haveCurrent, current, line, lineEnd);
                    continue;
                }
                next.startOffset = lineStart;
                next.endOffset = lineEnd;
                if (haveCurrent) consumer_.onRecord(std::move(current));
                current = std::move(next);
                haveCurrent = true;
                continue;
            }
            handleContinuation(haveCurrent, current, line, lineEnd);
        }
        if (haveCurrent) consumer_.onRecord(std::move(current));
        return true;
    }
private:
    void handleContinuation(bool& haveCurrent, Record& current, const string& line, uint64_t lineEnd) const {
        if (!haveCurrent) {
            return;
        }
        switch (options_.multilineMode) {
            case MultiLineMode::On:
            case MultiLineMode::Pass:
                if (!current.meldung.empty()) current.meldung += '\n';
                current.meldung += line;
                current.endOffset = lineEnd;
                break;
            case MultiLineMode::Off:
            case MultiLineMode::Ignore:
                break;
        }
    }
    const Options& options_;
    RecordConsumer& consumer_;
};

/**
 * Record-Consumer zum Aufbau der Analysebasis.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct AnalysisBuilder : RecordConsumer {
    AnalysisData data;
    unordered_map<string, uint32_t> typeMap;
    unordered_map<string, uint32_t> senderMap;
    unordered_map<string, uint32_t> objectMap;

    uint32_t getOrAdd(unordered_map<string, uint32_t>& mapRef, vector<DictEntry>& dict, vector<vector<uint32_t>>& postings, const string& value) {
        auto it = mapRef.find(value);
        if (it != mapRef.end()) return it->second;
        uint32_t id = static_cast<uint32_t>(dict.size());
        mapRef.emplace(value, id);
        dict.push_back({value, 0});
        postings.emplace_back();
        return id;
    }

    void onRecord(Record&& record) override {
        const uint32_t rid = static_cast<uint32_t>(data.records.size());
        uint32_t typeId = getOrAdd(typeMap, data.types, data.typePostings, record.typ);
        uint32_t senderId = getOrAdd(senderMap, data.senders, data.senderPostings, record.sender);
        uint32_t objectId = getOrAdd(objectMap, data.objectIds, data.objectIdPostings, record.objektId);
        ++data.types[typeId].count;
        ++data.senders[senderId].count;
        ++data.objectIds[objectId].count;
        data.typePostings[typeId].push_back(rid);
        data.senderPostings[senderId].push_back(rid);
        data.objectIdPostings[objectId].push_back(rid);
        if (data.typeToSenderCounts.size() < data.types.size()) data.typeToSenderCounts.resize(data.types.size());
        if (data.senderToTypeCounts.size() < data.senders.size()) data.senderToTypeCounts.resize(data.senders.size());
        auto& tsRow = data.typeToSenderCounts[typeId];
        auto tsIt = find_if(tsRow.begin(), tsRow.end(), [&](const PairCountEntry& e) { return e.otherId == senderId; });
        if (tsIt == tsRow.end()) tsRow.push_back({senderId, 1}); else ++tsIt->count;
        auto& stRow = data.senderToTypeCounts[senderId];
        auto stIt = find_if(stRow.begin(), stRow.end(), [&](const PairCountEntry& e) { return e.otherId == typeId; });
        if (stIt == stRow.end()) stRow.push_back({typeId, 1}); else ++stIt->count;
        data.records.push_back({record.timeKey, record.startOffset, record.endOffset, typeId, senderId, objectId});
    }
};

/**
 * Vereinigt mehrere Posting-Listen.
 * Parameter:
 * lists: Parameter
 * Rückgabewert: vector<uint32_t>
 */
vector<uint32_t> unionPostingLists(const vector<vector<uint32_t>*>& lists) {
    if (lists.empty()) return {};
    if (lists.size() == 1) return *lists[0];
    size_t total = 0;
    for (auto* p : lists) total += p->size();
    vector<uint32_t> merged;
    merged.reserve(total);
    for (auto* p : lists) merged.insert(merged.end(), p->begin(), p->end());
    sort(merged.begin(), merged.end());
    merged.erase(unique(merged.begin(), merged.end()), merged.end());
    return merged;
}

/**
 * Schneidet zwei sortierte ID-Listen.
 * Parameter:
 * a: Parameter
 * b: Parameter
 * Rückgabewert: vector<uint32_t>
 */
vector<uint32_t> intersectSorted(const vector<uint32_t>& a, const vector<uint32_t>& b) {
    if (a.empty() || b.empty()) return {};
    vector<uint32_t> out;
    out.reserve(min(a.size(), b.size()));
    size_t i = 0, j = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i] == b[j]) {
            out.push_back(a[i]);
            ++i; ++j;
        } else if (a[i] < b[j]) {
            ++i;
        } else {
            ++j;
        }
    }
    return out;
}

/**
 * Erzeugt alle Record-IDs von 0 bis n-1.
 * Parameter:
 * n: Parameter
 * Rückgabewert: vector<uint32_t>
 */
vector<uint32_t> allRecordIds(uint32_t n) {
    vector<uint32_t> ids(static_cast<size_t>(n));
    iota(ids.begin(), ids.end(), 0U);
    return ids;
}

/**
 * Prüft, ob ein Text den Suchstring enthält.
 * Parameter:
 * haystack: Parameter
 * needle: Parameter
 * Rückgabewert: bool
 */
bool containsText(const string& haystack, const string& needle) {
    return needle.empty() || haystack.find(needle) != string::npos;
}

/**
 * Prüft einen Record gegen aktive Filter.
 * Parameter:
 * record: Parameter
 * f: Parameter
 * Rückgabewert: bool
 */
bool matchesRecordFilters(const Record& record, const Filters& f) {
    if (!f.objectIds.empty() && f.objectIds.find(record.objektId) == f.objectIds.end()) return false;
    if (!f.types.empty() && f.types.find(record.typ) == f.types.end()) return false;
    if (!f.senders.empty() && f.senders.find(record.sender) == f.senders.end()) return false;
    if (f.timeFrom != 0 && record.timeKey < f.timeFrom) return false;
    if (f.timeTo != 0 && record.timeKey > f.timeTo) return false;
    if (!containsText(record.meldung, f.text)) return false;
    return true;
}

/**
 * Escaped einen Wert für CSV-Ausgabe.
 * Parameter:
 * input: Parameter
 * Rückgabewert: string
 */
string csvEscape(const string& input) {
    string out;
    out.reserve(input.size() + 8);
    out.push_back('"');
    for (char c : input) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out.push_back('"');
    return out;
}

/**
 * Schreibt den CSV-Header.
 * Parameter:
 * out: Parameter
 * Rückgabewert: void
 */
void writeCsvHeader(ostream& out) {
    out << "zeitstempel;objektId;typ;sender;meldung\n";
}

/**
 * Schreibt einen Record als CSV-Zeile.
 * Parameter:
 * out: Parameter
 * rec: Parameter
 * Rückgabewert: void
 */
void writeCsvRecord(ostream& out, const Record& rec) {
    out << csvEscape(rec.zeitstempel) << ';'
        << csvEscape(rec.objektId) << ';'
        << csvEscape(rec.typ) << ';'
        << csvEscape(rec.sender) << ';'
        << csvEscape(rec.meldung) << '\n';
}

/**
 * Schreibt CSV aus Hit-IDs mit Header und Header-Index.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * hitIds: Parameter
 * out: Parameter
 * exported: Parameter
 * Rückgabewert: bool
 */
bool writeCsvFromHitIdsWithHeader(const Options& options, const AnalysisHeader& header, const vector<uint32_t>& hitIds, ostream& out, uint64_t& exported) {
    ScopedProfile _profile(__func__);
    exported = 0;
    writeCsvHeader(out);
    if (hitIds.empty()) return true;

    const size_t chunkSize = 4096;
    for (size_t start = 0; start < hitIds.size(); start += chunkSize) {
        const size_t end = min(hitIds.size(), start + chunkSize);
        vector<uint32_t> chunkIds;
        chunkIds.reserve(end - start);

        // newest first for consistency with page
        for (size_t idx = end; idx > start; --idx) {
            chunkIds.push_back(hitIds[idx - 1]);
        }

        vector<RecordMeta> metas;
        if (!loadRecordMetasForIdsV2(options, header, chunkIds, metas)) return false;

        for (const auto& meta : metas) {
            Record rec;
            if (!readRecordByRange(options.file, meta.startOffset, meta.endOffset, options.multilineMode, rec)) continue;
            writeCsvRecord(out, rec);
            ++exported;
        }
    }
    return out.good();
}

/**
 * Schreibt CSV aus Hit-IDs und geladener Analysebasis.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * hitIds: Parameter
 * out: Parameter
 * exported: Parameter
 * Rückgabewert: bool
 */
bool writeCsvFromHitIdsWithData(const Options& options, const AnalysisData& data, const vector<uint32_t>& hitIds, ostream& out, uint64_t& exported) {
    ScopedProfile _profile(__func__);
    exported = 0;
    writeCsvHeader(out);
    for (size_t idx = hitIds.size(); idx > 0; --idx) {
        uint32_t rid = hitIds[idx - 1];
        const auto& meta = data.records[rid];
        Record rec;
        if (!readRecordByRange(options.file, meta.startOffset, meta.endOffset, options.multilineMode, rec)) continue;
        writeCsvRecord(out, rec);
        ++exported;
    }
    return out.good();
}

/**
 * Record-Consumer für CSV-Exporte.
 * Parameter: keine
 * Rückgabewert: keine
 */
struct CsvExportConsumer : RecordConsumer {
    const Options& options;
    ostream& out;
    uint64_t exported = 0;
    bool ok = true;

    CsvExportConsumer(const Options& opts, ostream& o) : options(opts), out(o) {
        writeCsvHeader(out);
    }

    void onRecord(Record&& record) override {
        if (!ok) return;
        if (!matchesRecordFilters(record, options.filters)) return;
        writeCsvRecord(out, record);
        if (!out.good()) ok = false;
        ++exported;
    }
};

/**
 * Exportiert CSV direkt durch Parsen der Logdatei.
 * Parameter:
 * options: Parameter
 * out: Parameter
 * exported: Parameter
 * Rückgabewert: bool
 */
bool exportCsvByParsing(const Options& options, ostream& out, uint64_t& exported) {
    ScopedProfile _profile(__func__);
    CsvExportConsumer consumer(options, out);
    Parser parser(options, consumer);
    if (!parser.run()) return false;
    if (!consumer.ok) return false;
    exported = consumer.exported;
    return true;
}

/**
 * Gibt die JSON-Antwort für CSV-Export aus.
 * Parameter:
 * outputFile: Parameter
 * exported: Parameter
 * Rückgabewert: void
 */
void emitExportJson(const string& outputFile, uint64_t exported) {
    cout << "{\n"
         << "  \"ok\": true,\n"
         << "  \"fehlermeldung\": \"\",\n"
         << "  \"csvDatei\": \"" << jsonEscape(outputFile) << "\",\n"
         << "  \"exportierteZeilen\": " << exported << "\n"
         << "}\n";
}



/**
 * Baut Kandidaten-IDs aus den gesetzten Filtern.
 * Parameter:
 * data: Parameter
 * f: Parameter
 * error: Parameter
 * skipDim: Parameter
 * Rückgabewert: vector<uint32_t>
 */
vector<uint32_t> buildCandidateIds(const AnalysisData& data, const Filters& f, string& error, FacetDimension skipDim = FacetDimension::None) {
    ScopedProfile _profile(__func__);
    vector<uint32_t> result;
    bool initialized = false;

    auto applyDimension = [&](const set<string>& selected, const vector<DictEntry>& dict, const vector<vector<uint32_t>>& postings) {
        vector<vector<uint32_t>*> lists;
        for (const auto& name : selected) {
            auto it = find_if(dict.begin(), dict.end(), [&](const DictEntry& e) { return e.value == name; });
            if (it == dict.end()) {
                result.clear();
                initialized = true;
                return;
            }
            size_t idx = static_cast<size_t>(distance(dict.begin(), it));
            lists.push_back(const_cast<vector<uint32_t>*>(&postings[idx]));
        }
        vector<uint32_t> unioned = unionPostingLists(lists);
        if (!initialized) {
            result = std::move(unioned);
            initialized = true;
        } else {
            result = intersectSorted(result, unioned);
        }
    };

    if (skipDim != FacetDimension::Type && !f.types.empty()) applyDimension(f.types, data.types, data.typePostings);
    if (initialized && result.empty()) return result;
    if (skipDim != FacetDimension::Sender && !f.senders.empty()) applyDimension(f.senders, data.senders, data.senderPostings);
    if (initialized && result.empty()) return result;
    if (skipDim != FacetDimension::ObjectId && !f.objectIds.empty()) applyDimension(f.objectIds, data.objectIds, data.objectIdPostings);
    if (initialized && result.empty()) return result;

    if (!initialized) result = allRecordIds(static_cast<uint32_t>(data.records.size()));
    error.clear();
    return result;
}

/**
 * Baut Hit-IDs aus der Analysebasis.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * hitIds: Parameter
 * error: Parameter
 * skipDim: Parameter
 * Rückgabewert: bool
 */
bool buildHitIdsFromAnalysis(const Options& options, const AnalysisData& data, vector<uint32_t>& hitIds, string& error, FacetDimension skipDim = FacetDimension::None) {
    ScopedProfile _profile(__func__);
    vector<uint32_t> candidates = buildCandidateIds(data, options.filters, error, skipDim);
    if (!error.empty()) return false;
    hitIds.clear();
    hitIds.reserve(candidates.size());
    const bool needText = !options.filters.text.empty();
    for (uint32_t rid : candidates) {
        const auto& meta = data.records[rid];
        if (!matchesTimeRange(meta, options.filters)) continue;
        if (!needText) {
            hitIds.push_back(rid);
            continue;
        }
        Record rec;
        if (!readRecordByRange(options.file, meta.startOffset, meta.endOffset, options.multilineMode, rec)) continue;
        if (containsText(rec.meldung, options.filters.text)) hitIds.push_back(rid);
    }
    return true;
}

/**
 * Lädt oder baut den allgemeinen Query-Cache.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * cache: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool buildOrLoadQueryCache(const Options& options, const AnalysisData& data, QueryCache& cache, string& error) {
    ScopedProfile _profile(__func__);
    if (loadQueryCache(options, cache)) return true;
    cache = {};
    cache.signature = buildFilterSignature(options);
    if (!buildHitIdsFromAnalysis(options, data, cache.hitIds, error)) return false;
    if (!getFileInfoSimple(options.file, cache.logSize, cache.logMTime)) {
        error = "Datei konnte nicht gelesen werden.";
        return false;
    }
    if (!writeQueryCache(options, cache)) {
        // non-fatal
    }
    return true;
}

/**
 * Füllt Statistikwerte aus Hit-IDs.
 * Parameter:
 * data: Parameter
 * hitIds: Parameter
 * result: Parameter
 * Rückgabewert: void
 */
void fillStatsFromHits(const AnalysisData& data, const vector<uint32_t>& hitIds, StatsResult& result) {
    ScopedProfile _profile(__func__);
    result.total = hitIds.size();
    result.typeCounts.assign(data.types.size(), 0);
    result.senderCounts.assign(data.senders.size(), 0);
    result.objectIdCounts.assign(data.objectIds.size(), 0);
    for (uint32_t rid : hitIds) {
        const auto& meta = data.records[rid];
        ++result.typeCounts[meta.typeId];
        ++result.senderCounts[meta.senderId];
        ++result.objectIdCounts[meta.objectIdId];
    }
}

/**
 * Füllt globale Statistikwerte aus der Analysebasis.
 * Parameter:
 * data: Parameter
 * result: Parameter
 * Rückgabewert: void
 */
void fillStatsGlobal(const AnalysisData& data, StatsResult& result) {
    ScopedProfile _profile(__func__);
    result.total = data.records.size();
    result.typeCounts.assign(data.types.size(), 0);
    result.senderCounts.assign(data.senders.size(), 0);
    result.objectIdCounts.assign(data.objectIds.size(), 0);
    for (size_t i = 0; i < data.types.size(); ++i) result.typeCounts[i] = data.types[i].count;
    for (size_t i = 0; i < data.senders.size(); ++i) result.senderCounts[i] = data.senders[i].count;
    for (size_t i = 0; i < data.objectIds.size(); ++i) result.objectIdCounts[i] = data.objectIds[i].count;
}

/**
 * Füllt Facet-Schnittmengen aus der Analysebasis.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * result: Parameter
 * error: Parameter
 * Rückgabewert: void
 */
void fillIntersectionsFromAnalysis(const Options& options, const AnalysisData& data, StatsResult& result, string& error) {
    ScopedProfile _profile(__func__);
    result.typeCounts.assign(data.types.size(), 0);
    result.senderCounts.assign(data.senders.size(), 0);
    result.objectIdCounts.assign(data.objectIds.size(), 0);

    if (!options.filters.types.empty()) {
        vector<uint32_t> base;
        if (!buildHitIdsFromAnalysis(options, data, base, error, FacetDimension::Type)) return;
        for (uint32_t rid : base) ++result.typeCounts[data.records[rid].typeId];
    } else {
        vector<uint32_t> all;
        if (!buildHitIdsFromAnalysis(options, data, all, error, FacetDimension::None)) return;
        for (uint32_t rid : all) ++result.typeCounts[data.records[rid].typeId];
    }
    if (!error.empty()) return;

    if (!options.filters.senders.empty()) {
        vector<uint32_t> base;
        if (!buildHitIdsFromAnalysis(options, data, base, error, FacetDimension::Sender)) return;
        for (uint32_t rid : base) ++result.senderCounts[data.records[rid].senderId];
    } else {
        vector<uint32_t> all;
        if (!buildHitIdsFromAnalysis(options, data, all, error, FacetDimension::None)) return;
        for (uint32_t rid : all) ++result.senderCounts[data.records[rid].senderId];
    }
    if (!error.empty()) return;

    if (options.includeObjectIdFacets) {
        if (!options.filters.objectIds.empty()) {
            vector<uint32_t> base;
            if (!buildHitIdsFromAnalysis(options, data, base, error, FacetDimension::ObjectId)) return;
            for (uint32_t rid : base) ++result.objectIdCounts[data.records[rid].objectIdId];
        } else {
            vector<uint32_t> all;
            if (!buildHitIdsFromAnalysis(options, data, all, error, FacetDimension::None)) return;
            for (uint32_t rid : all) ++result.objectIdCounts[data.records[rid].objectIdId];
        }
    }
}


/**
 * Liefert die zu überspringende Trefferanzahl.
 * Parameter:
 * options: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t getSkipCount(const Options& options) {
    return options.useOffsetLimit ? static_cast<uint64_t>(options.offset)
                                  : static_cast<uint64_t>(options.page) * static_cast<uint64_t>(options.pageSize);
}

/**
 * Liefert die zu ladende Trefferanzahl.
 * Parameter:
 * options: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t getTakeCount(const Options& options) {
    return options.useOffsetLimit ? static_cast<uint64_t>(options.limit)
                                  : static_cast<uint64_t>(options.pageSize);
}

/**
 * Übernimmt Seitenzeilen aus Hit-IDs.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * hitIds: Parameter
 * out: Parameter
 * Rückgabewert: void
 */
void appendRowsFromHitIds(const Options& options, const AnalysisData& data, const vector<uint32_t>& hitIds, PageResult& out) {
    ScopedProfile _profile(__func__);
    out.total = hitIds.size();
    const uint64_t skip = getSkipCount(options);
    const uint64_t take = getTakeCount(options);
    if (take == 0 || skip >= hitIds.size()) {
        out.hasMore = false;
        return;
    }
    const uint64_t newestStart = hitIds.size() - 1 - skip;
    const uint64_t newestEndExclusive = (skip + take >= hitIds.size()) ? 0 : (hitIds.size() - (skip + take));
    for (uint64_t idx = newestStart + 1; idx > newestEndExclusive; --idx) {
        uint32_t rid = hitIds[static_cast<size_t>(idx - 1)];
        const auto& meta = data.records[rid];
        Record rec;
        if (readRecordByRange(options.file, meta.startOffset, meta.endOffset, options.multilineMode, rec)) {
            out.rows.push_back(std::move(rec));
        }
    }
    out.hasMore = (skip + take) < hitIds.size();
}

bool loadSelectedPostingUnionsForSimpleFiltersV2(
    const Options& options,
    const AnalysisHeader& header,
    vector<uint32_t>& typeIds,
    vector<uint32_t>& senderIds,
    vector<uint32_t>& objectIds,
    string& error) {
    ScopedProfile _profile(__func__);
    error.clear();
    string path = defaultIndexPath(options);
    ifstream in(path, ios::binary);
    if (!in) {
        error = "Indexdatei konnte nicht gelesen werden.";
        return false;
    }

    auto loadDim = [&](const set<string>& selected, uint64_t dictOffset, uint64_t postingsOffset, vector<uint32_t>& outIds, const char* errMsg) -> bool {
        outIds.clear();
        if (selected.empty()) return true;
        vector<DictEntry> dict;
        if (!loadDictionaryAt(in, dictOffset, dict)) {
            error = errMsg;
            return false;
        }
        vector<uint32_t> indices;
        if (!findPostingIndicesForValues(dict, selected, indices)) {
            outIds.clear();
            return true;
        }
        if (!loadPostingUnionAt(in, postingsOffset, indices, outIds)) {
            error = errMsg;
            return false;
        }
        return true;
    };

    if (!loadDim(options.filters.types, header.typesOffset, header.typePostingsOffset, typeIds, "Typ-Filter konnten nicht geladen werden.")) return false;
    if (!loadDim(options.filters.senders, header.sendersOffset, header.senderPostingsOffset, senderIds, "Sender-Filter konnten nicht geladen werden.")) return false;
    if (!loadDim(options.filters.objectIds, header.objectIdsOffset, header.objectIdPostingsOffset, objectIds, "ObjektId-Filter konnten nicht geladen werden.")) return false;
    return true;
}

/**
 * Versucht Paging für einfache Filter direkt aus dem Index.
 * Parameter:
 * options: Parameter
 * header: Parameter
 * result: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool tryPageStreamingSimpleV2(const Options& options, const AnalysisHeader& header, PageResult& result, string& error) {
    ScopedProfile _profile(__func__);
    if (!isSimplePostingOnlyFilter(options.filters)) return false;
    if (!hasActiveFilters(options.filters)) return false;

    vector<uint32_t> typeIds, senderIds, objectIds;
    if (!loadSelectedPostingUnionsForSimpleFiltersV2(options, header, typeIds, senderIds, objectIds, error)) {
        return false;
    }

    auto empty_selected = [&](const set<string>& selected, const vector<uint32_t>& ids) -> bool {
        return !selected.empty() && ids.empty();
    };
    if (empty_selected(options.filters.types, typeIds) ||
        empty_selected(options.filters.senders, senderIds) ||
        empty_selected(options.filters.objectIds, objectIds)) {
        result = {};
        return true;
    }

    const vector<uint32_t>* base = nullptr;
    enum class BaseDim { Type, Sender, ObjectId };
    BaseDim baseDim = BaseDim::Type;

    auto consider_base = [&](const vector<uint32_t>& ids, BaseDim dim) {
        if (ids.empty()) return;
        if (base == nullptr || ids.size() < base->size()) {
            base = &ids;
            baseDim = dim;
        }
    };
    consider_base(typeIds, BaseDim::Type);
    consider_base(senderIds, BaseDim::Sender);
    consider_base(objectIds, BaseDim::ObjectId);

    if (base == nullptr) return false;

    auto matches_aux = [&](uint32_t rid) -> bool {
        if (baseDim != BaseDim::Type && !typeIds.empty() && !binary_search(typeIds.begin(), typeIds.end(), rid)) return false;
        if (baseDim != BaseDim::Sender && !senderIds.empty() && !binary_search(senderIds.begin(), senderIds.end(), rid)) return false;
        if (baseDim != BaseDim::ObjectId && !objectIds.empty() && !binary_search(objectIds.begin(), objectIds.end(), rid)) return false;
        return true;
    };

    const uint64_t skip = getSkipCount(options);
    const uint64_t take = getTakeCount(options);
    result = {};
    result.rows.clear();

    uint64_t matched = 0;
    vector<uint32_t> neededIds;
    neededIds.reserve(static_cast<size_t>(take));

    const bool needExactTotal = options.includeTotal;
    const uint64_t neededMatchCountForPage = take == 0 ? 0 : (skip + take);
    const uint64_t neededMatchCountForHasMore = options.includeTotal ? 0 : (skip + take + 1);

    for (auto it = base->rbegin(); it != base->rend(); ++it) {
        uint32_t rid = *it;
        if (!matches_aux(rid)) continue;
        ++matched;

        if (matched > skip && neededIds.size() < take) {
            neededIds.push_back(rid);
        }

        if (!needExactTotal && neededMatchCountForHasMore != 0 && matched >= neededMatchCountForHasMore) {
            break;
        }
        if (!needExactTotal && neededMatchCountForPage != 0 && matched >= neededMatchCountForHasMore) {
            break;
        }
    }

    if (needExactTotal) {
        result.total = matched;
        result.hasMore = (skip + take) < matched;
    } else {
        result.total = matched;
        result.hasMore = matched > (skip + take);
    }

    if (neededIds.empty()) {
        if (options.includeTotal && matched <= skip) result.hasMore = false;
        return true;
    }

    vector<RecordMeta> metas;
    if (!loadRecordMetasForIdsV2(options, header, neededIds, metas)) {
        error = "Record-Metadaten konnten nicht geladen werden.";
        return false;
    }

    for (const auto& meta : metas) {
        Record rec;
        if (readRecordByRange(options.file, meta.startOffset, meta.endOffset, options.multilineMode, rec)) {
            result.rows.push_back(std::move(rec));
        }
    }

    if (!options.includeTotal) {
        // when we stopped early after skip+take+1 matches, result.total is not exact.
        // Keep compatibility by omitting total unless includeTotal was requested.
        result.total = 0;
    }
    return true;
}


/**
 * Hängt Continuation-Zeilen rückwärts an einen Record an.
 * Parameter:
 * record: Parameter
 * continuation: Parameter
 * mode: Parameter
 * Rückgabewert: bool
 */
bool appendContinuationReverse(Record& record, const vector<string>& continuation, MultiLineMode mode) {
    if (mode == MultiLineMode::Off || mode == MultiLineMode::Ignore) return true;
    for (auto it = continuation.rbegin(); it != continuation.rend(); ++it) {
        if (!record.meldung.empty()) record.meldung += '\n';
        record.meldung += *it;
    }
    return true;
}

/**
 * Liest eine Seite schnell rückwärts direkt aus dem Log.
 * Parameter:
 * options: Parameter
 * out: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool readReversePageFast(const Options& options, PageResult& out, string& error) {
    ScopedProfile _profile(__func__);
    ifstream in(options.file, ios::binary);
    if (!in) { error = "Datei konnte nicht gelesen werden."; return false; }
    in.seekg(0, ios::end);
    streamoff fileSize = in.tellg();
    if (fileSize <= 0) { out.hasMore = false; out.total = 0; return true; }

    const uint64_t skip = getSkipCount(options);
    const uint64_t take = getTakeCount(options);
    if (take == 0) { out.hasMore = false; out.total = 0; return true; }
    const size_t neededRecords = static_cast<size_t>(skip + take + 1);
    const size_t blockSize = 1 << 20;
    string carry;
    vector<Record> collected;
    vector<string> continuation;
    streamoff pos = fileSize;

    while (pos > 0 && collected.size() < neededRecords) {
        size_t toRead = static_cast<size_t>(min<streamoff>(pos, static_cast<streamoff>(blockSize)));
        pos -= static_cast<streamoff>(toRead);
        string block(toRead, '\0');
        in.seekg(pos);
        in.read(block.data(), static_cast<streamsize>(toRead));
        if (!in) { error = "Datei konnte nicht gelesen werden."; return false; }
        block += carry;
        size_t end = block.size();
        carry.clear();

        while (end > 0) {
            size_t start = block.rfind('\n', end - 1);
            if (start == string::npos) { carry = block.substr(0, end); break; }
            string line = block.substr(start + 1, end - start - 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            end = start;
            if (line.empty()) continue;
            if (isRecordStart(line)) {
                Record rec;
                if (parsePipeRecordHeader(line, rec)) {
                    appendContinuationReverse(rec, continuation, options.multilineMode);
                    continuation.clear();
                    collected.push_back(std::move(rec));
                    if (collected.size() >= neededRecords) break;
                } else if (options.multilineMode == MultiLineMode::On || options.multilineMode == MultiLineMode::Pass) {
                    continuation.push_back(std::move(line));
                }
            } else if (options.multilineMode == MultiLineMode::On || options.multilineMode == MultiLineMode::Pass) {
                continuation.push_back(std::move(line));
            }
        }
    }

    if (collected.size() < neededRecords && !carry.empty()) {
        if (!carry.empty() && carry.back() == '\r') carry.pop_back();
        if (!carry.empty() && isRecordStart(carry)) {
            Record rec;
            if (parsePipeRecordHeader(carry, rec)) {
                appendContinuationReverse(rec, continuation, options.multilineMode);
                continuation.clear();
                collected.push_back(std::move(rec));
            }
        }
    }

    const size_t offset = static_cast<size_t>(skip);
    const size_t end = min(collected.size(), static_cast<size_t>(skip + take));
    out.hasMore = collected.size() > (skip + take);
    out.total = 0;
    if (offset < end) out.rows.insert(out.rows.end(), collected.begin() + static_cast<ptrdiff_t>(offset), collected.begin() + static_cast<ptrdiff_t>(end));
    return true;
}

/**
 * Zählt Records schnell durch Parsen der Datei.
 * Parameter:
 * options: Parameter
 * total: Parameter
 * Rückgabewert: bool
 */
bool fastCountRecords(const Options& options, uint64_t& total) {
    ScopedProfile _profile(__func__);
    struct Counter : RecordConsumer {
        uint64_t count = 0;
        void onRecord(Record&&) override { ++count; }
    } counter;
    Parser parser(options, counter);
    if (!parser.run()) return false;
    total = counter.count;
    return true;
}

/**
 * Gibt ein String-Array als JSON aus.
 * Parameter:
 * dict: Parameter
 * counts: Parameter
 * Rückgabewert: void
 */
void emitStringArray(const vector<DictEntry>& dict, const vector<uint64_t>& counts) {
    cout << '[';
    bool first = true;
    for (size_t i = 0; i < dict.size(); ++i) {
        if (counts.empty() || counts[i] == 0) continue;
        if (!first) cout << ", ";
        first = false;
        cout << '"' << jsonEscape(dict[i].value) << '"';
    }
    cout << ']';
}

/**
 * Gibt ein Facet-Array als JSON aus.
 * Parameter:
 * dict: Parameter
 * counts: Parameter
 * Rückgabewert: void
 */
void emitFacetArray(const vector<DictEntry>& dict, const vector<uint64_t>& counts) {
    cout << '[';
    bool first = true;
    for (size_t i = 0; i < dict.size(); ++i) {
        if (counts.empty() || counts[i] == 0) continue;
        if (!first) cout << ", ";
        first = false;
        cout << "{\"wert\": \"" << jsonEscape(dict[i].value) << "\", \"anzahl\": " << counts[i] << '}';
    }
    cout << ']';
}

/**
 * Gibt die JSON-Antwort für Count aus.
 * Parameter:
 * total: Parameter
 * Rückgabewert: void
 */
void emitCountJson(uint64_t total) {
    cout << "{\n  \"ok\": true,\n  \"fehlermeldung\": \"\",\n  \"trefferGesamt\": " << total << "\n}\n";
}

/**
 * Gibt die JSON-Antwort für Facets aus.
 * Parameter:
 * data: Parameter
 * result: Parameter
 * includeObjectIdFacets: Parameter
 * Rückgabewert: void
 */
void emitFacetsJson(const AnalysisData& data, const StatsResult& result, bool includeObjectIdFacets) {
    cout << "{\n  \"ok\": true,\n  \"fehlermeldung\": \"\",\n  \"verfuegbareFilterTypen\": ";
    emitStringArray(data.types, result.typeCounts);
    cout << ",\n  \"verfuegbareSender\": ";
    emitStringArray(data.senders, result.senderCounts);
    if (includeObjectIdFacets) {
        cout << ",\n  \"verfuegbareObjektIds\": ";
        emitStringArray(data.objectIds, result.objectIdCounts);
    }
    cout << ",\n  \"facets\": {\n    \"typ\": ";
    emitFacetArray(data.types, result.typeCounts);
    cout << ",\n    \"sender\": ";
    emitFacetArray(data.senders, result.senderCounts);
    if (includeObjectIdFacets) {
        cout << ",\n    \"objektId\": ";
        emitFacetArray(data.objectIds, result.objectIdCounts);
    }
    cout << "\n  }\n}\n";
}

/**
 * Gibt die JSON-Antwort für Stats aus.
 * Parameter:
 * data: Parameter
 * result: Parameter
 * includeObjectIdFacets: Parameter
 * Rückgabewert: void
 */
void emitStatsJson(const AnalysisData& data, const StatsResult& result, bool includeObjectIdFacets) {
    cout << "{\n  \"ok\": true,\n  \"fehlermeldung\": \"\",\n  \"trefferGesamt\": " << result.total << ",\n  \"verfuegbareFilterTypen\": ";
    emitStringArray(data.types, result.typeCounts);
    cout << ",\n  \"verfuegbareSender\": ";
    emitStringArray(data.senders, result.senderCounts);
    if (includeObjectIdFacets) {
        cout << ",\n  \"verfuegbareObjektIds\": ";
        emitStringArray(data.objectIds, result.objectIdCounts);
    }
    cout << ",\n  \"facets\": {\n    \"typ\": ";
    emitFacetArray(data.types, result.typeCounts);
    cout << ",\n    \"sender\": ";
    emitFacetArray(data.senders, result.senderCounts);
    if (includeObjectIdFacets) {
        cout << ",\n    \"objektId\": ";
        emitFacetArray(data.objectIds, result.objectIdCounts);
    }
    cout << "\n  }\n}\n";
}

/**
 * Gibt die JSON-Antwort für Page aus.
 * Parameter:
 * options: Parameter
 * page: Parameter
 * Rückgabewert: void
 */
void emitPageJson(const Options& options, const PageResult& page) {
    cout << "{\n  \"ok\": true,\n  \"fehlermeldung\": \"\",\n  \"zeilen\": [\n";
    bool first = true;
    for (const auto& r : page.rows) {
        if (!first) cout << ",\n";
        first = false;
        cout << "    {"
             << "\"zeitstempel\": \"" << jsonEscape(r.zeitstempel) << "\", "
             << "\"objektId\": \"" << jsonEscape(r.objektId) << "\", "
             << "\"typ\": \"" << jsonEscape(r.typ) << "\", "
             << "\"sender\": \"" << jsonEscape(r.sender) << "\", "
             << "\"meldung\": \"" << jsonEscape(r.meldung) << "\"}";
    }
    cout << "\n  ],\n  \"hatWeitere\": " << (page.hasMore ? "true" : "false");
    if (options.includeTotal) cout << ",\n  \"trefferGesamt\": " << page.total;
    cout << "\n}\n";
}

/**
 * Gibt eine JSON-Fehlerantwort aus.
 * Parameter:
 * message: Parameter
 * Rückgabewert: void
 */
void emitErrorJson(const string& message) {
    cout << "{\n  \"ok\": false,\n  \"fehlermeldung\": \"" << jsonEscape(message) << "\"\n}\n";
}



/**
 * Löscht eine Datei, wenn sie vorhanden ist.
 * Parameter:
 * path: Parameter
 * Rückgabewert: bool
 */
bool removeIfExists(const string& path) {
    error_code ec;
    if (!fs::exists(path, ec)) return true;
    fs::remove(path, ec);
    return !ec;
}

/**
 * Zählt Query-Cache-Dateien zur Logdatei.
 * Parameter:
 * options: Parameter
 * Rückgabewert: uint64_t
 */
uint64_t countMatchingQueryCaches(const Options& options) {
    return cache_storage::countQueryCachesForLog(options.file);
}

/**
 * Löscht Query-Caches zur Logdatei.
 * Parameter:
 * options: Parameter
 * removed: Parameter
 * Rückgabewert: bool
 */
bool clearQueryCaches(const Options& options, uint64_t& removed) {
    return cache_storage::clearQueryCachesForLog(options.file, removed);
}

/**
 * Gibt die JSON-Antwort für Status aus.
 * Parameter:
 * options: Parameter
 * Rückgabewert: void
 */
void emitStatusJson(const Options& options) {
    uint64_t logSize = 0, logMTime = 0;
    const bool logOk = getFileInfoSimple(options.file, logSize, logMTime);
    const string indexPath = defaultIndexPath(options);
    error_code ec;
    const bool indexExists = fs::exists(indexPath, ec) && !ec;

    AnalysisHeader header;
    const bool indexReady = loadAnalysisHeaderOnly(options, header);
    const uint64_t queryCaches = countMatchingQueryCaches(options);
    cout << "{\n";
    cout << "  \"ok\": true,\n";
    cout << "  \"fehlermeldung\": \"\",\n";
    cout << "  \"datei\": \"" << jsonEscape(options.file) << "\",\n";
    cout << "  \"logVorhanden\": " << (logOk ? "true" : "false") << ",\n";
    cout << "  \"logGroesse\": " << logSize << ",\n";
    cout << "  \"logMTime\": " << logMTime << ",\n";
    cout << "  \"indexDatei\": \"" << jsonEscape(indexPath) << "\",\n";
    cout << "  \"indexVorhanden\": " << (indexExists ? "true" : "false") << ",\n";
    cout << "  \"indexNutzbar\": " << (indexReady ? "true" : "false") << ",\n";
    cout << "  \"recordsImIndex\": " << (indexReady ? header.recordCount : 0ULL) << ",\n";
    cout << "  \"snapshotGroesseImIndex\": " << (indexReady ? header.logSize : 0ULL) << ",\n";
    cout << "  \"queryCacheDateien\": " << queryCaches << ",\n";
    cout << "  \"bereitFuerFilter\": " << (indexReady ? "true" : "false") << "\n";
    cout << "}\n";
}

/**
 * Gibt die JSON-Antwort für Löschkommandos aus.
 * Parameter:
 * ok: Parameter
 * message: Parameter
 * removedIndex: Parameter
 * removedCaches: Parameter
 * Rückgabewert: void
 */
void emitClearJson(bool ok, const string& message, uint64_t removedIndex, uint64_t removedCaches) {
    cout << "{\n  \"ok\": " << (ok ? "true" : "false")
         << ",\n  \"fehlermeldung\": \"" << jsonEscape(message) << "\""
         << ",\n  \"entfernteIndexDateien\": " << removedIndex
         << ",\n  \"entfernteCacheDateien\": " << removedCaches
         << "\n}\n";
}

/**
 * Gibt Versionsinformationen aus.
 * Parameter: keine
 * Rückgabewert: void
 */
void printVersion() {
    cout << kProgramName << ' ' << kProgramVersion << "\n";
    cout << "License: see LICENSE file\n";
    cout << "More information: " << kProgramInfoUrl << "\n";
}

/**
 * Gibt die Hilfe aus.
 * Parameter: keine
 * Rückgabewert: void
 */
void printHelp() {
    cout << kProgramName << ' ' << kProgramVersion << "\n\n";
    cout << "Kommandos:\n";
    cout << "  page        - Tabellenzeilen laden\n";
    cout << "  count       - Trefferanzahl laden\n";
    cout << "  facets      - Filterwerte/Facetten laden\n";
    cout << "  stats       - count + facets laden\n";
    cout << "  build-index - Log komplett analysieren und persistente Analysebasis schreiben\n";
    cout << "  status      - Status von Log, Analysebasis und Query-Caches liefern\n";
    cout << "  clear-index - Persistente Analysebasis loeschen\n";
    cout << "  clear-cache - Query-Caches loeschen\n";
    cout << "  clear-all   - Analysebasis und Query-Caches loeschen\n";
    cout << "  export-csv  - Treffer als CSV exportieren\n";
    cout << "  help        - Hilfe anzeigen\n";
    cout << "  version     - Version, Lizenzhinweis und Projekt-URL anzeigen\n\n";
    cout << "Gemeinsame Parameter:\n";
    cout << "  --file <pfad>\n";
    cout << "  --index-file <pfad>\n";
    cout << "  --multiline-mode on|off|pass|ignore\n";
    cout << "  --filter-object-id <csv>\n";
    cout << "  --filter-type <csv>\n";
    cout << "  --filter-sender <csv>\n";
    cout << "  --filter-text <text>\n";
    cout << "  --filter-time-from <YYYY-MM-DD HH:MM:SS|Symcon-Format>\n";
    cout << "  --filter-time-to <YYYY-MM-DD HH:MM:SS|Symcon-Format>\n";
    cout << "  --no-index   Persistente Analysebasis ignorieren\n";
    cout << "  --profile    internes Timing auf stderr ausgeben\n";
    cout << "  --output <pfad> CSV-Datei fuer export-csv (sonst stdout)\n\n";
    cout << "page:\n  --page <n>\n  --page-size <n>\n  --offset <n>\n  --limit <n>\n  --include-total\n";
    cout << "  Hinweis: --offset/--limit ist fuer Modul-Integrationen gedacht und hat Vorrang vor --page/--page-size.\n\n";
    cout << "facets / stats:\n  --with-intersections\n  --include-objectid-facets\n";
    cout << "  Bedeutung von --with-intersections: Wenn Filter gesetzt sind, werden die anderen Filterwerte auf die jeweilige Schnittmenge reduziert.\n";
    cout << "  Fuer jede Facet-Dimension werden alle anderen aktiven Filter angewandt, der Filter derselben Dimension jedoch ausgeblendet.\n\n";
    cout << "Zielbild:\n";
    cout << "  erste ungefilterte Seite direkt aus dem Log\n";
    cout << "  danach komplette Analyse in .lauana aufbauen\n";
    cout << "  weitere Filter-, Count- und Facet-Anfragen aus Analysebasis bedienen\n\n";
    cout << "Hinweis zu Symlink und Snapshot:\n";
    cout << "  Fuer Modul-Integrationen sollte moeglichst immer die echte Logdatei und kein Symlink uebergeben werden.\n";
    cout << "  build-index arbeitet mit einem logischen Snapshot: Zu Beginn wird die aktuelle Dateigroesse gemerkt und nur bis zu dieser Groesse gelesen.\n";
    cout << "  So bleiben spaeterer Dateizuwachs durch laufendes Logging und der analysierte Stand voneinander getrennt, ohne eine langsame Dateikopie zu erzeugen.\n";
}

/**
 * Parst Kommandozeilenargumente in die Options-Struktur.
 * Parameter:
 * argc: Parameter
 * argv: Parameter
 * options: Parameter
 * error: Parameter
 * Rückgabewert: bool
 */
bool parseArgs(int argc, char** argv, Options& options, string& error) {
    if (argc < 2) { options.command = Command::Help; return true; }
    string cmd = argv[1];
    if (cmd == "page") options.command = Command::Page;
    else if (cmd == "count") options.command = Command::Count;
    else if (cmd == "facets") options.command = Command::Facets;
    else if (cmd == "stats") options.command = Command::Stats;
    else if (cmd == "build-index" || cmd == "analyze") options.command = Command::BuildIndex;
    else if (cmd == "status") options.command = Command::Status;
    else if (cmd == "clear-index") options.command = Command::ClearIndex;
    else if (cmd == "clear-cache") options.command = Command::ClearCache;
    else if (cmd == "clear-all") options.command = Command::ClearAll;
    else if (cmd == "export-csv") options.command = Command::ExportCsv;
    else if (cmd == "--help" || cmd == "help" || cmd == "-h") { options.command = Command::Help; return true; }
    else if (cmd == "--version" || cmd == "version") { options.command = Command::Version; return true; }
    else { error = "Unbekanntes Kommando: " + cmd; return false; }

    auto requireValue = [&](int& i) -> string {
        if (i + 1 >= argc) { error = string("Fehlender Wert für ") + argv[i]; return {}; }
        return argv[++i];
    };

    for (int i = 2; i < argc; ++i) {
        string arg = argv[i];
        if (arg == "--file") options.file = requireValue(i);
        else if (arg == "--index-file") options.indexFile = requireValue(i);
        else if (arg == "--output") options.outputFile = requireValue(i);
        else if (arg == "--page") options.page = static_cast<size_t>(stoull(requireValue(i)));
        else if (arg == "--page-size") options.pageSize = static_cast<size_t>(stoull(requireValue(i)));
        else if (arg == "--offset") { options.offset = static_cast<size_t>(stoull(requireValue(i))); options.useOffsetLimit = true; }
        else if (arg == "--limit") { options.limit = static_cast<size_t>(stoull(requireValue(i))); options.useOffsetLimit = true; }
        else if (arg == "--include-total") options.includeTotal = true;
        else if (arg == "--with-intersections") options.withIntersections = true;
        else if (arg == "--include-objectid-facets") options.includeObjectIdFacets = true;
        else if (arg == "--no-index") options.noIndex = true;
        else if (arg == "--profile") options.profile = true;
        else if (arg == "--filter-object-id") addCsvToSet(requireValue(i), options.filters.objectIds);
        else if (arg == "--filter-type") addCsvToSet(requireValue(i), options.filters.types);
        else if (arg == "--filter-sender") addCsvToSet(requireValue(i), options.filters.senders);
        else if (arg == "--filter-text") options.filters.text = requireValue(i);
        else if (arg == "--filter-time-from") options.filters.timeFrom = parseTimeArg(requireValue(i));
        else if (arg == "--filter-time-to") options.filters.timeTo = parseTimeArg(requireValue(i));
        else if (arg == "--multiline-mode") {
            string value = requireValue(i);
            if (value == "on") options.multilineMode = MultiLineMode::On;
            else if (value == "off") options.multilineMode = MultiLineMode::Off;
            else if (value == "pass") options.multilineMode = MultiLineMode::Pass;
            else if (value == "ignore") options.multilineMode = MultiLineMode::Ignore;
            else { error = "Ungültiger multiline-mode: " + value; return false; }
        } else {
            error = "Unbekannter Parameter: " + arg;
            return false;
        }
        if (!error.empty()) return false;
    }

    if ((options.command == Command::Page || options.command == Command::Count || options.command == Command::Facets || options.command == Command::Stats || options.command == Command::BuildIndex || options.command == Command::Status || options.command == Command::ClearIndex || options.command == Command::ClearCache || options.command == Command::ClearAll) && options.file.empty()) {
        error = "--file ist erforderlich";
        return false;
    }
    if (options.command == Command::Page) {
        if (options.useOffsetLimit) {
            if (options.limit == 0) {
                error = "--limit muss > 0 sein, wenn --offset/--limit verwendet wird";
                return false;
            }
        } else {
            if (options.pageSize == 0) {
                error = "--page-size muss > 0 sein";
                return false;
            }
        }
    }
    return true;
}

/**
 * Baut die Analysebasis durch Parsen der Logdatei auf.
 * Parameter:
 * options: Parameter
 * data: Parameter
 * Rückgabewert: bool
 */
bool buildAnalysisData(const Options& options, AnalysisData& data) {
    ScopedProfile _profile(__func__);
    AnalysisBuilder builder;
    if (!getFileInfoSimple(options.file, data.logSize, data.logMTime)) return false;
    data.multilineMode = multilineModeToString(options.multilineMode);
    builder.data.logSize = data.logSize;
    builder.data.logMTime = data.logMTime;
    builder.data.multilineMode = data.multilineMode;
    Options snapshotOptions = options;
    snapshotOptions.useSnapshotRead = true;
    snapshotOptions.snapshotSize = data.logSize;
    Parser parser(snapshotOptions, builder);
    if (!parser.run()) return false;
    data = std::move(builder.data);
    return true;
}

} // namespace

/**
 * Einstiegspunkt des Programms.
 * Parameter:
 * argc: Parameter
 * argv: Parameter
 * Rückgabewert: int
 */
int main(int argc, char** argv) {
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    Options options;
    string error;
    if (!parseArgs(argc, argv, options, error)) {
        emitErrorJson(error);
        return 2;
    }

    const char* envProfile = std::getenv("LAUANA_PROFILE");
    g_profileEnabled = options.profile || (envProfile != nullptr && string(envProfile) == "1");
    ProfileSummaryGuard _profileSummaryGuard;
    ScopedProfile _mainProfile("main_total");

    if (options.command != Command::Help && options.command != Command::Version) {
        ScopedProfile _profile("runDailyCleanup");
        cache_storage::runDailyCleanup();
    }

    switch (options.command) {
        case Command::Help:
            printHelp();
            return 0;
		case Command::Version:
			printVersion();
			return 0;
        case Command::Status:
            emitStatusJson(options);
            return 0;
        case Command::ClearIndex: {
            uint64_t removedIndex = 0;
            uint64_t removedCaches = 0;
            if (removeIfExists(defaultIndexPath(options))) removedIndex = 1;
            else { emitClearJson(false, "Indexdatei konnte nicht geloescht werden.", 0, 0); return 1; }
            emitClearJson(true, "", removedIndex, removedCaches);
            return 0;
        }
        case Command::ClearCache: {
            uint64_t removedCaches = 0;
            if (!clearQueryCaches(options, removedCaches)) { emitClearJson(false, "Cachedateien konnten nicht geloescht werden.", 0, 0); return 1; }
            emitClearJson(true, "", 0, removedCaches);
            return 0;
        }
        case Command::ClearAll: {
            uint64_t removedIndex = 0;
            uint64_t removedCaches = 0;
            if (removeIfExists(defaultIndexPath(options))) removedIndex = 1;
            else { emitClearJson(false, "Indexdatei konnte nicht geloescht werden.", 0, 0); return 1; }
            if (!clearQueryCaches(options, removedCaches)) { emitClearJson(false, "Cachedateien konnten nicht geloescht werden.", removedIndex, 0); return 1; }
            emitClearJson(true, "", removedIndex, removedCaches);
            return 0;
        }
        case Command::BuildIndex: {
            AnalysisData data;
            if (!buildAnalysisData(options, data)) {
                emitErrorJson("Analyse konnte nicht aufgebaut werden.");
                return 1;
            }
            if (!writeAnalysis(options, data)) {
                emitErrorJson("Indexdatei konnte nicht geschrieben werden.");
                return 1;
            }
            cout << "{\n  \"ok\": true,\n  \"fehlermeldung\": \"\",\n  \"indexDatei\": \"" << jsonEscape(defaultIndexPath(options)) << "\",\n  \"records\": " << data.records.size() << ",\n  \"snapshotGroesse\": " << data.logSize << "\n}\n";
            return 0;
        }
        case Command::Count: {
            if (options.noIndex) {
                uint64_t total = 0;
                if (!fastCountRecords(options, total)) {
                    emitErrorJson("Datei konnte nicht gelesen werden.");
                    return 1;
                }
                emitCountJson(total);
                return 0;
            }
            if (!hasActiveFilters(options.filters)) {
                AnalysisHeader header;
                if (loadAnalysisHeaderOnly(options, header)) {
                    emitCountJson(header.recordCount);
                    return 0;
                }
            }
            AnalysisHeader header;
            if (!options.noIndex && hasActiveFilters(options.filters) && isSimplePostingOnlyFilter(options.filters) && loadAnalysisHeaderOnly(options, header)) {
                QueryCache cache;
                if (!buildOrLoadSimpleQueryCacheV2(options, header, cache, error)) {
                    emitErrorJson(error.empty() ? "Gefilterte Menge konnte nicht aufgebaut werden." : error);
                    return 1;
                }
                emitCountJson(cache.hitIds.size());
                return 0;
            }
            AnalysisData data;
            if (loadAnalysis(options, data)) {
                if (!hasActiveFilters(options.filters)) {
                    emitCountJson(data.records.size());
                    return 0;
                }
                QueryCache cache;
                if (!buildOrLoadQueryCache(options, data, cache, error)) {
                    emitErrorJson(error.empty() ? "Gefilterte Menge konnte nicht aufgebaut werden." : error);
                    return 1;
                }
                emitCountJson(cache.hitIds.size());
                return 0;
            }
            uint64_t total = 0;
            if (!fastCountRecords(options, total)) {
                emitErrorJson("Datei konnte nicht gelesen werden.");
                return 1;
            }
            emitCountJson(total);
            return 0;
        }
        case Command::Facets:
        case Command::Stats: {
            AnalysisHeader header;
            if (!options.noIndex && loadAnalysisHeaderOnly(options, header)) {
                if (!hasActiveFilters(options.filters)) {
                    AnalysisData data;
                    if (!loadDictionariesOnlyV2(options, header, data)) {
                        emitErrorJson("Keine passende Analysebasis vorhanden. Bitte zuerst build-index ausführen.");
                        return 1;
                    }
                    StatsResult result;
                    fillStatsGlobal(data, result);
                    if (options.command == Command::Facets) emitFacetsJson(data, result, options.includeObjectIdFacets);
                    else emitStatsJson(data, result, options.includeObjectIdFacets);
                    return 0;
                }
                if (options.withIntersections && isSimplePostingOnlyFilter(options.filters)) {
                    AnalysisData data;
                    if (!loadDictionariesAndPairCountsV3(options, header, data)) {
                        emitErrorJson("Keine passende Analysebasis vorhanden. Bitte zuerst build-index ausführen.");
                        return 1;
                    }
                    StatsResult result;
                    if (tryFillIntersectionsPairCountsV3(options, header, data, result, error)) {
                        if (options.command == Command::Facets) emitFacetsJson(data, result, options.includeObjectIdFacets);
                        else emitStatsJson(data, result, options.includeObjectIdFacets);
                        return 0;
                    }
                    error.clear();
                    QueryCache cache;
                    if (!buildOrLoadSimpleQueryCacheV2(options, header, cache, error)) {
                        emitErrorJson(error.empty() ? "Gefilterte Menge konnte nicht aufgebaut werden." : error);
                        return 1;
                    }
                    result.total = cache.hitIds.size();
                    if (!fillIntersectionsSimpleV2(options, header, data, result, error)) {
                        emitErrorJson(error.empty() ? "Schnittmengen konnten nicht aufgebaut werden." : error);
                        return 1;
                    }
                    if (options.command == Command::Facets) emitFacetsJson(data, result, options.includeObjectIdFacets);
                    else emitStatsJson(data, result, options.includeObjectIdFacets);
                    return 0;
                }
            }
            AnalysisData data;
            if (!options.noIndex && loadAnalysis(options, data)) {
                StatsResult result;
                if (!hasActiveFilters(options.filters)) {
                    fillStatsGlobal(data, result);
                } else if (!options.withIntersections) {
                    QueryCache cache;
                    if (!buildOrLoadQueryCache(options, data, cache, error)) {
                        emitErrorJson(error.empty() ? "Gefilterte Menge konnte nicht aufgebaut werden." : error);
                        return 1;
                    }
                    fillStatsFromHits(data, cache.hitIds, result);
                } else {
                    QueryCache cache;
                    if (!buildOrLoadQueryCache(options, data, cache, error)) {
                        emitErrorJson(error.empty() ? "Gefilterte Menge konnte nicht aufgebaut werden." : error);
                        return 1;
                    }
                    result.total = cache.hitIds.size();
                    fillIntersectionsFromAnalysis(options, data, result, error);
                    if (!error.empty()) {
                        emitErrorJson(error);
                        return 1;
                    }
                }
                if (options.command == Command::Facets) emitFacetsJson(data, result, options.includeObjectIdFacets);
                else emitStatsJson(data, result, options.includeObjectIdFacets);
                return 0;
            }
            emitErrorJson("Keine passende Analysebasis vorhanden. Bitte zuerst build-index ausführen.");
            return 1;
        }
        case Command::ExportCsv: {
            uint64_t exported = 0;
            if (!options.outputFile.empty()) {
                ofstream out(options.outputFile, ios::binary | ios::trunc);
                if (!out) {
                    emitErrorJson("CSV-Datei konnte nicht geschrieben werden.");
                    return 1;
                }

                AnalysisHeader header;
                if (!options.noIndex && loadAnalysisHeaderOnly(options, header)) {
                    if (hasActiveFilters(options.filters) && isSimplePostingOnlyFilter(options.filters)) {
                        QueryCache cache;
                        if (!buildOrLoadSimpleQueryCacheV2(options, header, cache, error)) {
                            emitErrorJson(error.empty() ? "CSV-Export konnte nicht aufgebaut werden." : error);
                            return 1;
                        }
                        if (!writeCsvFromHitIdsWithHeader(options, header, cache.hitIds, out, exported)) {
                            emitErrorJson("CSV-Datei konnte nicht geschrieben werden.");
                            return 1;
                        }
                        emitExportJson(options.outputFile, exported);
                        return 0;
                    }
                }

                AnalysisData data;
                if (!options.noIndex && loadAnalysis(options, data)) {
                    if (!hasActiveFilters(options.filters)) {
                        vector<uint32_t> all = allRecordIds(static_cast<uint32_t>(data.records.size()));
                        if (!writeCsvFromHitIdsWithData(options, data, all, out, exported)) {
                            emitErrorJson("CSV-Datei konnte nicht geschrieben werden.");
                            return 1;
                        }
                        emitExportJson(options.outputFile, exported);
                        return 0;
                    }
                    QueryCache cache;
                    if (!buildOrLoadQueryCache(options, data, cache, error)) {
                        emitErrorJson(error.empty() ? "CSV-Export konnte nicht aufgebaut werden." : error);
                        return 1;
                    }
                    if (!writeCsvFromHitIdsWithData(options, data, cache.hitIds, out, exported)) {
                        emitErrorJson("CSV-Datei konnte nicht geschrieben werden.");
                        return 1;
                    }
                    emitExportJson(options.outputFile, exported);
                    return 0;
                }

                if (!exportCsvByParsing(options, out, exported)) {
                    emitErrorJson("CSV-Export konnte nicht erstellt werden.");
                    return 1;
                }
                emitExportJson(options.outputFile, exported);
                return 0;
            } else {
                AnalysisHeader header;
                if (!options.noIndex && loadAnalysisHeaderOnly(options, header)) {
                    if (hasActiveFilters(options.filters) && isSimplePostingOnlyFilter(options.filters)) {
                        QueryCache cache;
                        if (!buildOrLoadSimpleQueryCacheV2(options, header, cache, error)) {
                            emitErrorJson(error.empty() ? "CSV-Export konnte nicht aufgebaut werden." : error);
                            return 1;
                        }
                        if (!writeCsvFromHitIdsWithHeader(options, header, cache.hitIds, cout, exported)) {
                            emitErrorJson("CSV-Ausgabe konnte nicht geschrieben werden.");
                            return 1;
                        }
                        return 0;
                    }
                }

                AnalysisData data;
                if (!options.noIndex && loadAnalysis(options, data)) {
                    if (!hasActiveFilters(options.filters)) {
                        vector<uint32_t> all = allRecordIds(static_cast<uint32_t>(data.records.size()));
                        if (!writeCsvFromHitIdsWithData(options, data, all, cout, exported)) {
                            emitErrorJson("CSV-Ausgabe konnte nicht geschrieben werden.");
                            return 1;
                        }
                        return 0;
                    }
                    QueryCache cache;
                    if (!buildOrLoadQueryCache(options, data, cache, error)) {
                        emitErrorJson(error.empty() ? "CSV-Export konnte nicht aufgebaut werden." : error);
                        return 1;
                    }
                    if (!writeCsvFromHitIdsWithData(options, data, cache.hitIds, cout, exported)) {
                        emitErrorJson("CSV-Ausgabe konnte nicht geschrieben werden.");
                        return 1;
                    }
                    return 0;
                }

                if (!exportCsvByParsing(options, cout, exported)) {
                    emitErrorJson("CSV-Export konnte nicht erstellt werden.");
                    return 1;
                }
                return 0;
            }
        }


        case Command::Page: {
            if (!hasActiveFilters(options.filters) && !options.includeTotal) {
                PageResult result;
                if (!readReversePageFast(options, result, error)) {
                    emitErrorJson(error.empty() ? "Datei konnte nicht gelesen werden." : error);
                    return 1;
                }
                emitPageJson(options, result);
                return 0;
            }
            AnalysisHeader header;
            if (!options.noIndex && hasActiveFilters(options.filters) && isSimplePostingOnlyFilter(options.filters) && loadAnalysisHeaderOnly(options, header)) {
                PageResult result;
                if (tryPageStreamingSimpleV2(options, header, result, error)) {
                    emitPageJson(options, result);
                    return 0;
                }
                if (!error.empty()) {
                    emitErrorJson(error.empty() ? "Gefilterte Menge konnte nicht aufgebaut werden." : error);
                    return 1;
                }
                QueryCache cache;
                if (!buildOrLoadSimpleQueryCacheV2(options, header, cache, error)) {
                    emitErrorJson(error.empty() ? "Gefilterte Menge konnte nicht aufgebaut werden." : error);
                    return 1;
                }
                result.total = cache.hitIds.size();
                const uint64_t skip = getSkipCount(options);
                const uint64_t take = getTakeCount(options);
                if (take != 0 && skip < cache.hitIds.size()) {
                    const uint64_t newestStart = cache.hitIds.size() - 1 - skip;
                    const uint64_t newestEndExclusive = (skip + take >= cache.hitIds.size()) ? 0 : (cache.hitIds.size() - (skip + take));
                    for (uint64_t idx = newestStart + 1; idx > newestEndExclusive; --idx) {
                        uint32_t rid = cache.hitIds[static_cast<size_t>(idx - 1)];
                        RecordMeta meta;
                        if (!readRecordMetaAtV2(options, header, rid, meta)) continue;
                        Record rec;
                        if (readRecordByRange(options.file, meta.startOffset, meta.endOffset, options.multilineMode, rec)) {
                            result.rows.push_back(std::move(rec));
                        }
                    }
                    result.hasMore = (skip + take) < cache.hitIds.size();
                }
                emitPageJson(options, result);
                return 0;
            }
            AnalysisData data;
            if (!options.noIndex && loadAnalysis(options, data)) {
                if (!hasActiveFilters(options.filters)) {
                    vector<uint32_t> all = allRecordIds(static_cast<uint32_t>(data.records.size()));
                    PageResult result;
                    appendRowsFromHitIds(options, data, all, result);
                    emitPageJson(options, result);
                    return 0;
                }
                QueryCache cache;
                if (!buildOrLoadQueryCache(options, data, cache, error)) {
                    emitErrorJson(error.empty() ? "Gefilterte Menge konnte nicht aufgebaut werden." : error);
                    return 1;
                }
                PageResult result;
                appendRowsFromHitIds(options, data, cache.hitIds, result);
                emitPageJson(options, result);
                return 0;
            }
            emitErrorJson("Keine passende Analysebasis vorhanden. Bitte zuerst build-index ausführen.");
            return 1;
        }
        case Command::None:
        default:
            emitErrorJson("Kein Kommando angegeben.");
            return 2;
    }
}
