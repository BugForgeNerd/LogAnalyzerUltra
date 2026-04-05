# LogAnalyzer Ultra – CLI API (Symcon Integration)

Diese Dokumentation beschreibt die stabile CLI-API zur Integration in ein Symcon-Modul.  
Alle Kommandos geben JSON auf `stdout` zurück.

---

# Allgemeines

## Basisparameter

- `--file <pfad>` : Logdatei
- `--multiline-mode on|off|pass|ignore` : Standard `on`

Filter (optional):

- `--filter-type <Wert>[,<Wert>...]`
- `--filter-sender <Wert>[,<Wert>...]`
- `--filter-object-id <Wert>[,<Wert>...]`
- `--filter-text <Substring>`
- `--filter-time-from <YYYY-MM-DD HH:MM:SS|Symcon-Format>`
- `--filter-time-to <YYYY-MM-DD HH:MM:SS|Symcon-Format>`

---

# Paging

Es gibt zwei Varianten:

- `--page` / `--page-size`
- `--offset` / `--limit` (**empfohlen für Modul-Integration**)

Regel:
- `--offset/--limit` hat Vorrang vor `--page/--page-size`

Beispiel:

```bash
./loganalyzer-ultra page --file logfile.log --offset 800677 --limit 978
```

---

# Sortierung der Daten

`page` liefert Datensätze standardmäßig **neueste zuerst**.

Das gilt für:
- ungefilterte Seiten
- gefilterte Seiten
- Deep Paging mit `--offset/--limit`

Hintergrund:
- in der Logdatei stehen neue Datensätze physisch unten
- in der API werden sie logisch oben geliefert

---

# Snapshot-Verhalten

Beim Aufruf von `build-index` wird ein **logischer Snapshot** der Logdatei erzeugt.

Das bedeutet:
- aktuelle Dateigröße wird zu Build-Beginn gemerkt
- der Parser liest nur bis zu genau dieser Größe
- später angehängte Logeinträge werden bei diesem Build ignoriert
- es wird **keine Kopie der Logdatei** erzeugt
- die bisher erreichte Performance bleibt erhalten

Damit entsteht ein stabiler Analysezustand zum Zeitpunkt des Build-Starts.

## Praktische Bedeutung

Wenn Symcon während des Build-Prozesses weiter in die laufende Logdatei schreibt:
- diese neuen Einträge fließen **nicht** in den gerade laufenden Build ein
- sie werden erst nach einem bewussten neuen `build-index` berücksichtigt

## Warum das wichtig ist

Das Modul soll immer mit einem festen Stand arbeiten:
- Nutzer öffnet Log
- Analyse bezieht sich auf genau diesen Stand
- neuer Stand erst auf ausdrückliche Nutzeraktion

---

# Symlink-Verhalten

## Empfehlung

Das Modul soll **möglichst die echte Logdatei** an das Programm übergeben, **keinen Symlink**.

Beispiel vermeiden:

```text
logfile.log -> logfile1774994976.log
```

Besser:

```bash
--file logfile1774994976.log
```

## Warum

Das vereinfacht:
- die Zuordnung Logdatei ↔ Index ↔ Cache
- die Trennung zwischen rotierten Logdateien
- das Snapshot-Verhalten
- die Wiederverwendbarkeit der Sidecar-Dateien

## Wenn trotzdem ein Symlink übergeben wird

Dann gilt aktuell grundsätzlich:
- die übergebene Datei ist die Basis für die Dateibenennung der Sidecar-Dateien
- empfohlen bleibt aber, das bereits im Modul zu vermeiden

---

# Index- und Cache-Dateien

Für jede untersuchte Logdatei werden **eigene Sidecar-Dateien** erzeugt.

## Persistente Analysebasis / Index

Dateiname:

```text
<logdatei>.lauana
```

Beispiel:

```text
logfile1774994976.log.lauana
```

Diese Datei enthält u. a.:
- Snapshot-Dateigröße
- Snapshot-mtime
- Dictionaries für `type`, `sender`, `objectId`
- Record-Metadaten mit Offsets
- Posting-Listen für Filterdimensionen

## Query-Cache

Dateiname:

```text
<logdatei>.lauqry.<hash>.cache
```

Beispiel:

```text
logfile1774994976.log.lauqry.9af31d2.cache
```

Diese Datei enthält u. a.:
- gefilterte Trefferlisten / Record-IDs
- Snapshot-Metadaten
- Filter-Signatur

## Ältere Hit-Caches

In älteren Zwischenständen existierten zusätzlich Dateien wie:

```text
<logdatei>.lauhits.<hash>.cache
```

Für die aktuelle Modulintegration ist entscheidend:
- jede Logdatei hat ihre **eigenen** Sidecar-Dateien
- verschiedene Logdateien dürfen sich nicht ins Gehege kommen

---

# Wie die Zuordnung zwischen Logdatei und Sidecars funktioniert

Die Zuordnung läuft über den **Dateipfad der Logdatei**.

Das bedeutet:
- `logfile.log` bekommt eigene Sidecars
- `logfile1773510542.log` bekommt andere Sidecars
- `logfile1774994976.log` bekommt wieder eigene Sidecars

Beispiele:

```text
logfile.log.lauana
logfile.log.lauqry.<hash>.cache
```

und separat:

```text
logfile1773510542.log.lauana
logfile1773510542.log.lauqry.<hash>.cache
```

Dadurch bleiben verschiedene Logs im selben Ordner getrennt.

---

# Der Hash im Query-Cache

Der Hash ist **nicht** die Hauptidentität der Logdatei.

Er dient dazu, **unterschiedliche Filterzustände** derselben Logdatei auseinanderzuhalten.

Der Hash basiert auf einer Filter-Signatur, in der typischerweise enthalten sind:
- Dateipfad
- `multiline-mode`
- Textfilter
- Zeitfilter von/bis
- `objectId`-Filter
- `type`-Filter
- `sender`-Filter

Dadurch gilt:
- gleiche Logdatei + andere Filter = anderer Cache
- andere Logdatei + gleiche Filter = anderer Cache

## Bedeutung

Der Hash sorgt dafür, dass Query-Caches sich nicht gegenseitig überschreiben.

Beispiel:
- `MESSAGE + Settings`
- `WARNING + TestSender`

werden als getrennte Cache-Dateien gehalten.

---

# Ablaufmodell (empfohlen)

1. Schnellanzeige ungefiltert
2. `build-index` im Hintergrund
3. `status` pollen
4. danach Filter / Facets / Paging

---

# Kommandos

## 1. Schnellanzeige / Paging

```text
page
```

Beispiel:

```bash
./loganalyzer-ultra page --file logfile.log --offset 0 --limit 200
```

Rückgabe:

```json
{
  "ok": true,
  "fehlermeldung": "",
  "zeilen": [],
  "hatWeitere": true
}
```

---

## 2. Index aufbauen

```text
build-index
```

Beispiel:

```bash
./loganalyzer-ultra build-index --file logfile.log --multiline-mode on
```

Rückgabe:

```json
{
  "ok": true,
  "fehlermeldung": "",
  "indexDatei": "logfile.log.lauana",
  "records": 3152213,
  "snapshotGroesse": 356663137
}
```

---

## 3. Status

```text
status
```

Wichtige Felder:
- `indexVorhanden`
- `indexNutzbar`
- `bereitFuerFilter`
- `recordsImIndex`
- `snapshotGroesseImIndex`
- `queryCacheDateien`

Das Modul pollt periodisch `status` und aktiviert Filter, sobald:

```text
bereitFuerFilter = true
```

---

## 4. Facets (Filterwerte)

```text
facets
```

### Ohne Schnittmengen

```bash
./loganalyzer-ultra facets --file logfile.log
```

### Mit Schnittmengen

```bash
./loganalyzer-ultra facets --file logfile.log --with-intersections
```

### Verhalten `--with-intersections`

Wenn Filter gesetzt sind, werden **die anderen Filterdimensionen reduziert**.

Beispiel:

Aktiver Filter:

```text
--filter-sender Settings
```

Dann werden `typ`-Filter nur aus der Schnittmenge mit `Settings` gebildet.

Regel:
- Für jede Dimension werden **alle anderen aktiven Filter angewandt**
- Der Filter der **eigenen** Dimension wird für die Facet-Berechnung ignoriert

---

## 5. Count

Gesamt:

```bash
./loganalyzer-ultra count --file logfile.log
```

Gefiltert:

```bash
./loganalyzer-ultra count --file logfile.log --filter-type MESSAGE --filter-sender Settings
```

---

## 6. Gefiltertes Paging

```bash
./loganalyzer-ultra page --file logfile.log --filter-type MESSAGE --filter-sender Settings
```

Mit Bereich:

```bash
./loganalyzer-ultra page --file logfile.log --offset 800677 --limit 200 --filter-type WARNING
```

---

## 7. Cache / Index löschen

Query Cache:

```bash
./loganalyzer-ultra clear-cache --file logfile.log
```

Index:

```bash
./loganalyzer-ultra clear-index --file logfile.log
```

Alles:

```bash
./loganalyzer-ultra clear-all --file logfile.log
```

---

# Hintergrundanalyse

Empfohlenes Modulverhalten:

1. `page` ungefiltert
2. `build-index` starten (asynchron)
3. periodisch `status`
4. bei `bereitFuerFilter=true`:
   - `facets`
   - `count`
   - gefilterte `page`

---

# Beispiel kompletter Ablauf

```text
page
build-index
status (poll)
facets
count
page --filter...
```

---

# Performance-Erwartung

- erste ungefilterte Seite: sehr schnell
- `build-index`: einmalig teuer, abhängig von Loggröße
- danach:
  - `facets` schnell
  - `count` schnell
  - gefilterte `page` schnell
  - Deep Paging stabil

Der Snapshot selbst soll **keine nennenswerte zusätzliche Build-Kosten** verursachen.

---

# Exit Verhalten

Alle Kommandos liefern JSON in diesem Grundschema:

```text
ok = true/false
fehlermeldung = ""
```

Bei Fehlern:
- `ok = false`
- `fehlermeldung` enthält die Ursache

---

# Praktische Empfehlung für Symcon

## Im Modul

- keine Symlink-Pfade an das Programm übergeben
- stattdessen immer die echte Logdatei
- `build-index` bewusst neu anstoßen, wenn ein neuer Stand gewünscht ist

## Im Programm

- Snapshot schützt vor weiterem Schreiben während der Analyse
- Sidecars bleiben dateispezifisch getrennt
- Query-Caches sind filterspezifisch über Hash getrennt

Damit bekommt ihr:
- stabile Analysezustände
- klare Trennung zwischen verschiedenen Logdateien
- gute Performance
- reproduzierbares Verhalten


---

# 18. Erweiterte Performance-Architektur (LAUANA3)

Ab der aktuellen Version wurde die Performance der Schnittmengen-Berechnung
(`facets --with-intersections`, `stats`, teilweise `count` und `page`)
grundlegend verbessert.

## 18.1 Paarweise Voraggregation

Beim Aufruf von `build-index` werden zusätzlich zu den bisherigen
Posting-Listen paarweise Relationen voraggregiert:

- `type → sender`
- `sender → type`

Diese werden direkt im Index gespeichert und beim Laden des Headers
verfügbar gemacht. Dadurch können Schnittmengen ohne vollständige
Trefferlisten-Rekonstruktion bestimmt werden.

## 18.2 Verhalten von `facets --with-intersections`

Vorher:
- vollständige Trefferliste wurde aufgebaut
- Metadaten wurden geladen
- Ziel-Dimension wurde neu gezählt
- Laufzeit abhängig von Trefferanzahl

Jetzt:
- direkte Lookup-Tabelle
- keine Trefferlisten
- keine Metadaten-Ladung
- Laufzeit abhängig nur von Anzahl Facet-Werte

Komplexität:

Vorher:
O(Anzahl Treffer)

Jetzt:
O(Anzahl Facet-Werte)

## 18.3 Beispiel

Filter:

```
--filter-type WARNING
```

Vorher:
- alle WARNING Treffer durchlaufen
- Sender zählen

Jetzt:
- `type→sender` Tabelle direkt lesen

## 18.4 Auswirkungen

Verbessert:

- `facets --with-intersections`
- `stats --with-intersections`
- `count` mit einfachen Filtern
- `page` gefilterte erste Seiten

Keine Änderung:

- CSV Export
- TMP Storage
- Cache Verhalten
- CLI Parameter
- Multiline-Modus

## 18.5 Speicherbedarf

Die zusätzlichen Tabellen sind kompakt gespeichert als:

```
typeId -> [(senderId,count), ...]
senderId -> [(typeId,count), ...]
```

Der Index wächst nur minimal.

## 18.6 Build-Zeit

Die zusätzliche Berechnung erfolgt während des normalen
Record-Durchlaufs und erhöht die Build-Zeit praktisch nicht.

## 18.7 Performance-Zielbild

Erwartete Laufzeiten (typisch):

- facets: ~0.04s
- facets intersections: ~0.04s
- count filtered: ~0.01s
- page filtered first: ~0.01s
- deep page: abhängig von Trefferanzahl

Diese Zeiten sind unabhängig davon,
wie häufig ein Filterwert vorkommt.

# 19. CSV Export

Das Kommando `export-csv` ermöglicht den Export von Logeinträgen als CSV-Datei.  
Es unterstützt dieselben Filter wie `page`, `count`, `facets`.

Der Export greift auf vorhandene Index- und Cache-Dateien zurück und ist daher auch
bei großen Logdateien performant.

---

## Basisaufruf

```bash
./loganalyzer-ultra export-csv --file logfile.log
```

Dies schreibt die CSV direkt auf `stdout`.

Beispiel:

```bash
./loganalyzer-ultra export-csv --file logfile.log > export.csv
```

---

## Export in Datei

```bash
./loganalyzer-ultra export-csv --file logfile.log --output export.csv
```

Rückgabe:

```json
{
  "ok": true,
  "fehlermeldung": "",
  "csvDatei": "export.csv",
  "exportierteZeilen": 1234
}
```

---

## Export mit Filtern

Beispiel:

```bash
./loganalyzer-ultra export-csv \
  --file logfile.log \
  --filter-type WARNING \
  --filter-sender Settings \
  --output warning_settings.csv
```

Alle bekannten Filter werden unterstützt:

- --filter-type
- --filter-sender
- --filter-object-id
- --filter-text
- --filter-time-from
- --filter-time-to

---

## Export mit Paging / Bereich

```bash
./loganalyzer-ultra export-csv \
  --file logfile.log \
  --offset 0 \
  --limit 1000 \
  --output first1000.csv
```

Alternativ:

```bash
./loganalyzer-ultra export-csv \
  --file logfile.log \
  --page 0 \
  --page-size 500 \
  --output page0.csv
```

---

## CSV Format

zeitstempel;objektId;typ;sender;meldung

---

## Verhalten ohne --output

CSV wird direkt auf stdout geschrieben.

---

## Performance

- mit Index: sehr schnell
- ohne Index: langsamer

---

# Haftungsausschluss

Dieses Projekt wird ohne jegliche ausdrückliche oder stillschweigende Gewährleistung bereitgestellt.  
Die Nutzung erfolgt ausschließlich auf eigene Verantwortung.

Insbesondere wird keine Garantie übernommen für:

- Funktionsfähigkeit in produktiven Umgebungen  
- Datenintegrität oder Datenverlust  
- Kompatibilität mit bestimmten Systemen oder Symcon-Versionen  
- Performance unter spezifischen Lastbedingungen  

Der Einsatz in produktiven Systemen sollte nur nach ausreichenden Tests erfolgen.  
Der Autor übernimmt keinerlei Haftung für direkte oder indirekte Schäden, die durch die Nutzung entstehen.

---

# Lizenz

Dieses Projekt steht unter der im Repository enthaltenen Lizenz.  