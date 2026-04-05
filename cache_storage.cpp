#include "cache_storage.h"

#include <chrono>
#include <fstream>
#include <sstream>
#include <system_error>

namespace cache_storage {
namespace {

constexpr const char* kProgramDirName = "loganalyzer-ultra";
constexpr const char* kCleanupStampFile = "cleanup.stamp";
constexpr std::uint64_t kCleanupIntervalSeconds = 24ULL * 60ULL * 60ULL;

/**
 * Berechnet 64bit FNV-1a Hash.
 * s: Eingabestring
 */
std::uint64_t fnv1a64(const std::string& s) {
    std::uint64_t hash = 1469598103934665603ULL;
    for (unsigned char c : s) {
        hash ^= static_cast<std::uint64_t>(c);
        hash *= 1099511628211ULL;
    }
    return hash;
}

/**
 * Wandelt 64bit Wert in Hex-String.
 * value: Eingabewert
 */
std::string toHex(std::uint64_t value) {
    static const char* digits = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i) {
        out[static_cast<std::size_t>(i)] = digits[value & 0xFULL];
        value >>= 4U;
    }
    return out;
}

/**
 * Liefert Basisverzeichnis für Cache-Dateien.
 */
fs::path getBaseDir() {
    std::error_code ec;
    fs::path temp = fs::temp_directory_path(ec);
    if (ec || temp.empty()) {
        ec.clear();
        temp = fs::current_path(ec);
        if (ec || temp.empty()) {
            return fs::path(".") / kProgramDirName;
        }
    }
    return temp / kProgramDirName;
}

/**
 * Normalisiert Logdateipfad.
 * logFile: Eingabepfad
 */
std::string normalizeLogPath(const std::string& logFile) {
    std::error_code ec;
    fs::path p(logFile);

    fs::path normalized = fs::weakly_canonical(p, ec);
    if (ec) {
        ec.clear();
        normalized = fs::absolute(p, ec);
        if (ec) {
            ec.clear();
            normalized = p;
        }
        normalized = normalized.lexically_normal();
    }

    return normalized.string();
}

/**
 * Erzeugt eindeutigen Schlüssel für Logdatei.
 * normalizedLogPath: Normalisierter Pfad
 */
std::string buildSourceKey(const std::string& normalizedLogPath) {
    return toHex(fnv1a64(normalizedLogPath));
}

/**
 * Liest komplette Datei in String.
 * path: Dateipfad
 * out: Zielstring
 */
bool readWholeTextFile(const fs::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream oss;
    oss << in.rdbuf();
    if (!in.good() && !in.eof()) return false;
    out = oss.str();
    return true;
}

/**
 * Liest source-Pfad aus Meta-Datei.
 * metaFile: Metadatei
 * sourcePath: Ergebnis
 */
bool readSourcePathFromMeta(const fs::path& metaFile, std::string& sourcePath) {
    std::string content;
    if (!readWholeTextFile(metaFile, content)) return false;

    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.rfind("source=", 0) == 0) {
            sourcePath = line.substr(7);
            return !sourcePath.empty();
        }
    }
    return false;
}

/**
 * Löscht Datei falls vorhanden.
 * path: Dateipfad
 */
void removeFileIfExists(const fs::path& path) {
    std::error_code ec;
    if (fs::exists(path, ec)) {
        ec.clear();
        fs::remove(path, ec);
    }
}

/**
 * Entfernt Index und Cache-Artefakte.
 * baseDir: Basisverzeichnis
 * sourceKey: Schlüssel der Logdatei
 */
void removeArtifactsForKey(const fs::path& baseDir, const std::string& sourceKey) {
    std::error_code ec;

    removeFileIfExists(baseDir / ("idx_" + sourceKey + ".lauana"));
    removeFileIfExists(baseDir / ("src_" + sourceKey + ".meta"));

    const std::string prefix = "qry_" + sourceKey + "_";
    for (const auto& entry : fs::directory_iterator(baseDir, ec)) {
        if (ec) return;
        if (!entry.is_regular_file(ec)) {
            if (ec) ec.clear();
            continue;
        }

        const std::string name = entry.path().filename().string();
        if (name.rfind(prefix, 0) == 0 && entry.path().extension() == ".cache") {
            fs::remove(entry.path(), ec);
            if (ec) return;
        }
    }
}

/**
 * Liest Cleanup-Zeitstempel.
 * path: Stamp-Datei
 */
std::uint64_t readCleanupStamp(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return 0;

    std::uint64_t epoch = 0;
    in >> epoch;
    if (!in) return 0;
    return epoch;
}

/**
 * Schreibt Cleanup-Zeitstempel.
 * path: Stamp-Datei
 * epoch: Zeitwert
 */
void writeCleanupStamp(const fs::path& path, std::uint64_t epoch) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return;
    out << epoch;
}

/**
 * Liefert aktuelle Epoch-Zeit in Sekunden.
 */
std::uint64_t currentEpochSeconds() {
    const auto now = std::chrono::system_clock::now();
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    return secs < 0 ? 0 : static_cast<std::uint64_t>(secs);
}

} // namespace

/**
 * Ermittelt Cache-Pfade für Logdatei.
 * logFile: Logdateipfad
 */
ManagedPaths resolvePaths(const std::string& logFile) {
    ManagedPaths paths;
    paths.baseDir = getBaseDir();
    paths.sourceLogPath = normalizeLogPath(logFile);
    paths.sourceKey = buildSourceKey(paths.sourceLogPath);
    paths.indexFile = paths.baseDir / ("idx_" + paths.sourceKey + ".lauana");
    paths.metaFile = paths.baseDir / ("src_" + paths.sourceKey + ".meta");
    return paths;
}

/**
 * Baut Pfad für Query-Cache.
 * logFile: Logdateipfad
 * filterSignature: Filtersignatur
 */
std::string buildQueryCachePath(const std::string& logFile, const std::string& filterSignature) {
    const ManagedPaths paths = resolvePaths(logFile);
    const std::string filterKey = toHex(fnv1a64(filterSignature));
    return (paths.baseDir / ("qry_" + paths.sourceKey + "_" + filterKey + ".cache")).string();
}

/**
 * Stellt Basisverzeichnis sicher.
 */
bool ensureBaseDir() {
    std::error_code ec;
    const fs::path dir = getBaseDir();
    if (fs::exists(dir, ec)) return !ec;
    ec.clear();
    return fs::create_directories(dir, ec) || fs::exists(dir, ec);
}

/**
 * Aktualisiert Source-Metadaten.
 * paths: Pfadinformationen
 */
void touchSourceMeta(const ManagedPaths& paths) {
    if (!ensureBaseDir()) return;

    const std::uint64_t now = currentEpochSeconds();
    const fs::path tempMeta = paths.metaFile.string() + ".tmp";

    std::ofstream out(tempMeta, std::ios::binary | std::ios::trunc);
    if (!out) return;

    out << "source=" << paths.sourceLogPath << "\n";
    out << "source_key=" << paths.sourceKey << "\n";
    out << "last_seen_epoch=" << now << "\n";
    out.close();
    if (!out) {
        removeFileIfExists(tempMeta);
        return;
    }

    std::error_code ec;
    fs::rename(tempMeta, paths.metaFile, ec);
    if (ec) {
        ec.clear();
        fs::remove(paths.metaFile, ec);
        ec.clear();
        fs::rename(tempMeta, paths.metaFile, ec);
        if (ec) {
            removeFileIfExists(tempMeta);
        }
    }
}

/**
 * Führt tägliche Cache-Bereinigung aus.
 */
void runDailyCleanup() {
    if (!ensureBaseDir()) return;

    const fs::path baseDir = getBaseDir();
    const fs::path stampFile = baseDir / kCleanupStampFile;

    const std::uint64_t now = currentEpochSeconds();
    const std::uint64_t lastCleanup = readCleanupStamp(stampFile);

    if (lastCleanup != 0 && now >= lastCleanup && (now - lastCleanup) < kCleanupIntervalSeconds) {
        return;
    }

    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(baseDir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file(ec)) {
            if (ec) ec.clear();
            continue;
        }

        const fs::path file = entry.path();
        const std::string name = file.filename().string();

        if (file.extension() != ".meta" || name.rfind("src_", 0) != 0) {
            continue;
        }

        std::string sourcePath;
        if (!readSourcePathFromMeta(file, sourcePath)) {
            const std::string stem = file.stem().string();
            if (stem.size() > 4) {
                removeArtifactsForKey(baseDir, stem.substr(4));
            } else {
                removeFileIfExists(file);
            }
            continue;
        }

        std::error_code existsEc;
        if (!fs::exists(fs::path(sourcePath), existsEc) || existsEc) {
            const std::string stem = file.stem().string();
            if (stem.size() > 4) {
                removeArtifactsForKey(baseDir, stem.substr(4));
            } else {
                removeFileIfExists(file);
            }
        }
    }

    writeCleanupStamp(stampFile, now);
}

/**
 * Zählt Query-Caches für Logdatei.
 * logFile: Logdateipfad
 */
std::uint64_t countQueryCachesForLog(const std::string& logFile) {
    const ManagedPaths paths = resolvePaths(logFile);
    std::error_code ec;

    if (!fs::exists(paths.baseDir, ec) || ec) return 0;

    const std::string prefix = "qry_" + paths.sourceKey + "_";
    std::uint64_t count = 0;

    for (const auto& entry : fs::directory_iterator(paths.baseDir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file(ec)) {
            if (ec) ec.clear();
            continue;
        }

        const std::string name = entry.path().filename().string();
        if (name.rfind(prefix, 0) == 0 && entry.path().extension() == ".cache") {
            ++count;
        }
    }

    return count;
}

/**
 * Löscht Query-Caches für Logdatei.
 * logFile: Logdateipfad
 * removed: Anzahl gelöscht
 */
bool clearQueryCachesForLog(const std::string& logFile, std::uint64_t& removed) {
    removed = 0;
    const ManagedPaths paths = resolvePaths(logFile);
    std::error_code ec;

    if (!fs::exists(paths.baseDir, ec)) return !ec;
    if (ec) return false;

    const std::string prefix = "qry_" + paths.sourceKey + "_";
    for (const auto& entry : fs::directory_iterator(paths.baseDir, ec)) {
        if (ec) return false;
        if (!entry.is_regular_file(ec)) {
            if (ec) return false;
            continue;
        }

        const std::string name = entry.path().filename().string();
        if (name.rfind(prefix, 0) == 0 && entry.path().extension() == ".cache") {
            fs::remove(entry.path(), ec);
            if (ec) return false;
            ++removed;
        }
    }

    return true;
}

} // namespace cache_storage
