#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

namespace cache_storage {

namespace fs = std::filesystem;

/**
 * Verwaltete Pfade für Index- und Metadateien.
 * baseDir: Basisverzeichnis der Cache-Dateien
 * indexFile: Pfad zur Indexdatei
 * metaFile: Pfad zur Metadatei
 * sourceLogPath: Ursprünglicher Logdateipfad
 * sourceKey: Interner Schlüssel der Quelldatei
 */
struct ManagedPaths {
    fs::path baseDir;
    fs::path indexFile;
    fs::path metaFile;
    std::string sourceLogPath;
    std::string sourceKey;
};

/**
 * Ermittelt alle verwalteten Pfade für eine Logdatei.
 * logFile: Pfad zur Logdatei
 */
ManagedPaths resolvePaths(const std::string& logFile);

/**
 * Baut den Pfad für einen Query-Cache.
 * logFile: Pfad zur Logdatei
 * filterSignature: Signatur der aktiven Filter
 */
std::string buildQueryCachePath(const std::string& logFile, const std::string& filterSignature);

/**
 * Stellt das Basisverzeichnis für Cache-Dateien sicher.
 */
bool ensureBaseDir();

/**
 * Aktualisiert die Metadaten einer Quelldatei.
 * paths: Verwaltete Pfade der Quelldatei
 */
void touchSourceMeta(const ManagedPaths& paths);

/**
 * Führt die tägliche Bereinigung alter Cache-Dateien aus.
 */
void runDailyCleanup();

/**
 * Zählt Query-Cache-Dateien für eine Logdatei.
 * logFile: Pfad zur Logdatei
 */
std::uint64_t countQueryCachesForLog(const std::string& logFile);

/**
 * Löscht Query-Cache-Dateien für eine Logdatei.
 * logFile: Pfad zur Logdatei
 * removed: Anzahl gelöschter Dateien
 */
bool clearQueryCachesForLog(const std::string& logFile, std::uint64_t& removed);

} // namespace cache_storage
