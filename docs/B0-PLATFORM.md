# B0: Docker Desktop / WSL – Plattformversuch

Stand: 10.11.2026. **Teilnachweise bestanden; B0 und Fremdkundenbetrieb bleiben offen.**
Dies ist ein isolierter Versuch zum [Mehrkundenentwurf](MULTITENANCY.md), keine
Änderung an Private Stable 2.9.6 und keine Kunden-Provisionierung.

## Aufbau und beobachtete Ergebnisse

Ausführung auf Docker Desktop Engine 29.8.1, cgroup v2, WSL-Kernel
6.18.54.1-microsoft-standard-WSL2. Verwendet wurden die eingefrorenen UI-, PHP-
und FTP-Images. Zwei jeweils 64 MiB vorab belegte ext4-Dateien wurden ausschließlich
in neuen Testverzeichnissen eingehängt und als Linux-Bind-Mounts übergeben.
Keine bestehenden Datenpfade, Firewallregeln oder Dienste wurden geändert.

Der vollständige Versuch bestand 78 Prüfungen. Die Rohdaten einschließlich
Engine-/Image-Identität und Quellhash liegen in
[b0-platform-2026-11-01.json](verification-records.md#b0-platform-2026-11-01).

| Grenze | Tatsächlich beobachtet |
|---|---|
| Dateisystem | Container sehen eine Dateisystemgröße von 62.607.360 Bytes und 1.024 Inodes pro Testbereich |
| Datenmenge | Schreiben in A endet mit `ENOSPC`; B bleibt schreibfähig und antwortet per HTTP |
| Inodes | Neue Dateien in A enden bei erschöpften Inodes mit `ENOSPC`, obwohl Datenblöcke frei sind; B antwortet weiter |
| Unix-Rechte | PHP schreibt als `23001:23001`; Betreiber-UID `1001` kann über vererbte ACL bearbeiten; UID `23002` erhält keinen Zugriff |
| FTPS | Drei aufeinanderfolgende Sitzungen und Dateiänderungen funktionieren mit derselben numerischen Identität; voller Datenträger führt zu FTP `451`; nach Freigabe von Platz gelingen Upload und Download wieder |
| Dateizugriff | Symlink auf den fremden Hostpfad ist im Kundencontainer unzugänglich; Docker-Socket fehlt; Root-Dateisystem ist nicht schreibbar |
| Kundennetze | A/B sind jeweils in einem eigenen internen Dual-Stack-Netz mit `gateway_mode_ipv4/ipv6=isolated`; der gemeinsame Testbeobachter erreicht beide HTTP-Dienste |
| Negativproben | A/B erreichen den anderen Dienst weder über Namen noch IPv4/IPv6; eigene PHP-Prozesse erreichen den eigenen Dienst, aber nicht die geprüften fremden/Host-/Betreiber-/Internet-Ziele |
| Host und Egress | Ein veröffentlichter synthetischer Host-Endpunkt, Betreiber-Port 9090 und `docs.docker.com:443` sind aus dem Kontrollnetz erreichbar und aus den Kundennetzen nicht erreichbar |
| Prozessressourcen | 96 MiB RAM, kein Swap, 32 PIDs und 0,25 CPU sind effektiv; Speicherprobe wird durch OOM beendet, weitere Prozesse mit `EAGAIN` verweigert, CPU gedrosselt |
| Temporäre Daten | 8 MiB tmpfs endet mit `ENOSPC` |
| Kurze Parallelprobe | B beantwortet mehrere HTTP-Anfragen während fünf Sekunden CPU-Last in A innerhalb des Testbudgets von zwei Sekunden einschließlich Docker-Exec-Aufwand |
| Wiederöffnen | Fehlender Mount wird im Test vor Containerstart abgewiesen; nach Aushängen/Einhängen und Container-Neuanlage bleiben Daten, ACL und begrenztes Dateisystem erhalten |
| Bestehender Betrieb | IDs und Laufzustand aller neun privaten MeowHome-Container vor/nach dem Versuch identisch; keine Testcontainer oder Testnetze zurückgelassen |

Die FTP-Probe verwendet den vorhandenen Server und ein synthetisches Konto.
Sie prüft Rechte und Kapazitätsfehler auf dem begrenzten Dateisystem. Sie ersetzt
nicht die spätere kundenspezifische Auth-Erzeugung oder den Nachweis öffentlich
erreichbarer FTPS-Endpunkte.

**Im Versuch gefundene Lifecycle-Falle:** Docker Desktop behielt zusätzliche
Bind-Mounts unter `/mnt/wsl/docker-desktop-bind-mounts/Ubuntu-24.04/…`, nachdem
Container und ursprüngliche Mounts entfernt waren. Damit blieben Loop-Geräte
aktiv; ext4-Metadaten änderten eine zunächst erfasste Image-Prüfsumme nachträglich.
Die Testbereinigung ordnet deshalb jeden Export seinem exakten registrierten
Backingfile beziehungsweise Konfigurationspfad zu, hängt ausschließlich diese
Exporte regulär aus und verlangt anschließend die Freigabe der Loop-Geräte.
Bei unbekannten Mounts oder Fehlern bleiben die Dateien erhalten. Prüfsummen
entstehen erst nach dieser Freigabe. Frühere Testreste wurden gezielt bereinigt.
Dieser Pfad nutzt beobachtete Desktop-Interna und ist **kein bereits freigegebener
Produktionsadapter**; der endgültige Host-Lifecycle muss diese Abhängigkeit klären.

## Wiederholen

[Testprogramm](../tests/probe_customer_platform.py), ausschließlich als WSL-Root
und gegen die ausdrücklich gewählte Desktop-Engine. Es zieht keine Images nach.
Ein falscher Engine-Identifier führt vor jeder Mutation zum Abbruch; dies wurde
negativ getestet. Die Befehle werden aus dem Quellordner ausgeführt. MEOWHOME_TEST_ENGINE_ID bezeichnet die vorab geprüfte Desktop-Engine, WINDOWS_PYTHON den Pfad zum Windows-Interpreter. UID und Port sind an die Testumgebung anzupassen.

```bash
export DOCKER_HOST=unix:///mnt/wsl/docker-desktop/shared-sockets/guest-services/Ubuntu-24.04.docker.container-proxy.sock
python3 tests/probe_customer_platform.py \
  --engine-id "${MEOWHOME_TEST_ENGINE_ID:?}" \
  --output /tmp/meowhome-b0-new-run.json
```

Das Ausgabeziel muss neu sein. Standardmäßig werden auch die Testdateisysteme
entfernt. `--keep-restart-data` bewahrt nach erfolgreichem Lauf ausschließlich
den synthetischen Datenbestand unter `/var/tmp/meowhome-b0-…` auf; Container,
Netze und Mounts werden trotzdem abgebaut. Zwei Image-Dateien belegen insgesamt
128 MiB. Das JSON nennt ihren genauen Pfad und ihre SHA-256-Prüfsummen.

## Echter Docker-Desktop-/WSL-Neustart: bestanden

Am 01.11.2026 wurde das ausdrücklich freigegebene Zeitfenster genutzt: Docker
Desktop und der native Docker-Dienst wurden geordnet gestoppt, anschließend
`wsl --shutdown` ausgeführt. Beide Distributionen waren gestoppt. Nach dem Start
war die Kernel-Boot-ID nachweislich eine andere; der Windows-Host selbst wurde
nicht neu gestartet.

Der [Fortsetzungsversuch](verification-records.md#b0-after-restart-2026-11-01) bestand alle
neun Prüfungen: unveränderte Image-Dateien vor dem Einhängen, richtige Datenmarker,
62.607.360 Dateisystem-Bytes und 1.024 Inodes in beiden Bereichen, Betreiber-ACL
sowie erneutes tatsächliches Schreiben bis `ENOSPC` in A und B. Unbekannte oder
fehlende Mounts wurden vor Containerstart abgewiesen. Testcontainer, Mounts,
Desktop-Exporte und Loop-Geräte wurden anschließend vollständig freigegeben.

Der ausgeführte Fortsetzungsbefehl lautete:

```bash
python3 tests/probe_customer_platform.py \
  --engine-id "${MEOWHOME_TEST_ENGINE_ID:?}" \
  --resume-after-restart /tmp/meowhome-b0-new-run.json \
  --output /tmp/meowhome-b0-after-restart.json
```

Dieselbe `DOCKER_HOST`-Auswahl ist erforderlich. Der Fortsetzungsmodus verlangt
eine andere Kernel-Boot-ID, unveränderte Test-Images und unveränderte Datenimage-
Hashes. Er prüft danach echten Datenzugriff, Betreiber-ACL und erneutes Vollschreiben
bis zur Grenze. Ein Aufruf ohne echten Neustart wurde korrekt zurückgewiesen.
Der Fortsetzungstest hängt die Image-Dateisysteme selbst erneut ein. Der Erfolg
belegt deshalb keine automatische Startreihenfolge oder automatische
Mount-Wiederherstellung durch WSL.

Die ursprünglichen SHA-256-Werte stehen weiterhin unter `restart_data` im ersten
Bericht. Die Image-Dateien wurden durch den Schreibversuch verbraucht und danach
gezielt entfernt (128 MiB). **Der obige Befehl ist ein Ausführungsnachweis und kann
nicht mit dem alten Datenbestand wiederholt werden.** Ein neuer Neustartversuch
benötigt einen neuen Lauf mit `--keep-restart-data` und dessen eigenen JSON-Bericht.

### Wiederanlauf der vorhandenen Dienste

Die private Installation wurde nach dem Neustart separat geprüft. Der Bestand anderer
Anwendungen und die einzelnen Antworten der privaten Websites werden lokal archiviert.

Vor dem Neustart zeigte `/var/run/docker.sock` bereits auf Docker Desktop,
obwohl der native Docker-Dienst parallel aktiv war. Der native Bestand wurde
deshalb zusätzlich über dessen containerd-Tasks erfasst. Die explizite Wahl und
Identitätsprüfung der Engine bleiben zwingend; eine feste Socket-Adresse allein
beweist bei dieser Koexistenz nicht die richtige Engine.

Bei normalem Fehler, SIGINT oder SIGTERM läuft die gezielte Bereinigung. SIGKILL,
Stromausfall oder WSL-Abbruch können sie verhindern. In diesem Fall anhand des
Run-Namens im JSON ausschließlich Docker-Ressourcen mit Label
`io.meowhome.b0-probe=<run>` prüfen/entfernen und die im Bericht genannten
Test-Mounts aushängen. Den konkreten Scratch-Pfad erst entfernen, wenn dort kein
Dateisystem einschließlich Desktop-Export mehr darauf zugreift und `losetup -j`
für die Testimages leer bleibt. Kein globales `docker prune`, keine pauschale
Bereinigung anderer Loop-Geräte oder MeowHome-Verzeichnisse.

Zusätzlich ausgeführt: [falsche Engine](verification-records.md#b0-wrong-engine-2026-11-01)
und [Fortsetzung ohne Neustart](verification-records.md#b0-no-reboot-2026-11-01) wurden vor
Mutationen abgewiesen. Bei [injiziertem SIGTERM](verification-records.md#b0-sigterm-2026-11-01)
mit aktiven Containern und Mounts wurden anschließend auch alle zugehörigen
Export- und Loop-Referenzen entfernt. Diese drei erwarteten Fehlerausgänge sind
separate Negativprüfungen und nicht Teil der 78 erfolgreichen Hauptprüfungen.
SIGINT wurde nicht separat injiziert. Projektregression: 144 Tests, vier
umgebungsabhängige Ausnahmen; Python- und Shell-Syntaxprüfungen bestanden.

## Offene B0-Grenzen und nächste Arbeit

- MariaDB beendet sich beim unten beschriebenen echten Platzmangel. Die isolierte
  Wiederherstellung funktioniert, aber ein dauerhafter Betreiberpfad für
  Reserven, Erkennung und Wiederanlauf sowie dessen Grenzen fehlen noch.
- Einbindung der isoliert geprüften Mount-/Compose-Startreihenfolge in die spätere
  Bereitstellung. Automatischer Windows-/WSL-Kaltstart und Ausfall der gesamten
  Desktop-Engine sind damit noch nicht geprüft.
- Vollständige geplante Netzmatrix für getrennte Web/PHP/DB/FTPS-Dienste,
  tatsächliche WSL-/Windows-/LAN-Endpunkte, Control sowie veröffentlichte Ports.
  Für einzelne Host-IPv6-Ziele fehlt ein separat erfolgreicher Positivnachweis;
  die Kundennetz-IPv6-Verbindungen selbst wurden positiv und negativ geprüft.
- Einbindung der unten geprüften Datenbank-, Backup- und Anwendungslog-Grenzen in
  den späteren Host-Lifecycle; vollständiges Inventar aller schreibbaren Pfade.
  Physischer Docker-Logverbrauch und gemeinsames Hostbudget sind noch ungemessen.
- Dauerlast, Verbindungszahlen, Aggregation aller Dienste je Kunde und messbare
  Betreiber-/Hostreserven. Die kurze HTTP-Probe definiert keine Produktions-SLA.
- Kontrollierte ausgehende Internetverbindungen; der aktuelle Versuch erlaubt
  Kunden grundsätzlich keinen Egress. Updates, APIs und SMTP sind damit nicht gelöst.
- Hostseitige Bereitstellung und Startreihenfolge: Ein fehlender Mount darf nie
  durch ein gewöhnliches unbeschränktes Verzeichnis ersetzt werden. Der Testguard
  ist noch keine Integration in Installer, Compose oder Control.

Die Versuche stützen begrenzte, hostseitig vorbereitete Kunden-Dateisysteme als
Option. Über deren dauerhafte Bereitstellung entscheidet erst die nächste
Architekturstufe. Control erhält dafür keine generische Shell-/Mount-Schnittstelle.
Das bestehende Laufzeitmodell bleibt unverändert.

## Ergänzung: Datenbank, Backup und Logs unter Platzmangel

Der [Storage-Versuch](../tests/probe_customer_storage.py) verwendet die bestehende
Probe für Engine-Prüfung, endliche Dateisysteme und gezielte Bereinigung. A und B
haben jeweils ein 256-MiB-ext4-Image, eigene UID/GID, keine Netzverbindung oder
veröffentlichten Ports, ein schreibgeschütztes Root-Dateisystem sowie begrenzte
CPU-, RAM-, PID- und tmpfs-Ressourcen. Ein drittes 256-MiB-Image dient ausschließlich
dem frischen Restore. Backupziel und Anwendungslog erhalten jeweils 16 MiB.
Dies ist ein Testaufbau, keine Kunden-Provisionierung oder Datenbank-Rechteprüfung.

Die [Rohdaten](verification-records.md#b0-storage-2026-11-01) enthalten Image-IDs,
Quellhashes, tatsächliche Fehler und die Bereinigung. Die verwendete MariaDB
10.11.16 stammt aus dem eingefrorenen privaten Image. Der gemeinsame Abschlusslauf
bestand alle 19 Eingrenzungs-/Recovery-Prüfungen bei den unten ausdrücklich
offenen Befunden. Ein vollständiger Lauf:

```bash
export DOCKER_HOST=unix:///mnt/wsl/docker-desktop/shared-sockets/guest-services/Ubuntu-24.04.docker.container-proxy.sock
python3 tests/probe_customer_storage.py \
  --engine-id "${MEOWHOME_TEST_ENGINE_ID:?}" \
  --output /tmp/meowhome-b0-storage-new-run.json
```

Das Ausgabeziel muss neu sein; mindestens 2 GiB freier WSL-Speicher werden vorab
verlangt. Es werden maximal 800 MiB an Datenimages vorab belegt, keine Images
nachgeladen und keine vorhandenen Dienste neu gestartet. `--section database`,
`backup` oder `logs` begrenzt einen Diagnose-Lauf. Der Vergleich mit der alten
Backup-Implementierung benötigt den lokalen, unveränderten Stable-Tag.

| Versuch | Beobachtetes Ergebnis und Grenze |
|---|---|
| Datenbank A vollschreiben | 160 bestätigte Inserts mit je 1 MiB Nutzdaten; InnoDB meldet Fehler 28 und einen fatalen Platzmangel beim Rollback. Der Prozess endet mit 139, der Client verliert die Verbindung. Kein OOM-Kill. **Keine sanfte Quota-Verweigerung.** |
| Trennung und Datenbank-Recovery | B kann während A voll/ausgefallen ist schreiben. Nach Entfernen einer ausschließlich synthetischen 8-MiB-Reserve startet A wieder. Ursprünglicher Marker und Zeilenanzahl aller bestätigten Inserts bleiben erhalten. Nach Löschen nur der Test-Fülltabelle gelingen neuer Insert und weiterer Container-Neustart. |
| Fehler im eingefrorenen Backup | Die alte Implementierung wird ausschließlich in der Testkopie ausgeführt. Echter `ENOSPC` beim äußeren Archiv hinterlässt eine öffentliche, unvollständige Archivdatei. Der Fehlerausgang wird ausdrücklich erkannt. |
| Backup-Fix in 2.9.7-dev.1 | Derselbe Platzmangel hinterlässt kein veröffentlichtes Archiv und keine Arbeitsdateien; die vorherige Sicherung bleibt bytegleich. Ein erfolgreicher Kontrolllauf bestätigt Modus 0600 und UID/GID 23001. |
| Backup und Restore nach Platzfreigabe | Format-v2-Archiv enthält SQL und die 2-MiB-Test-Webdatei. Der unveränderte Restore-Owner spielt es in eine frische, begrenzte Datenbank ein; SQL-Marker und SHA-256 der Webdatei stimmen. Bs vorhandener Marker bleibt gleich. |
| Docker-Logrotation | 9 MiB synthetische Ausgabe bei `local`, `max-size=1m`, `max-file=2`, ohne Kompression: ältester Marker entfernt, neuester vorhanden, weniger als 3 MiB über `docker logs` abrufbar. Das misst Aufbewahrungsverhalten, **keine physischen Daemon-Dateibytes**. |
| Anwendungslog | Schreiben auf eigenem 16-MiB-Dateisystem endet mit `ENOSPC`; nach Trunkieren der synthetischen Logdatei steigt der freie Platz und ein neuer, synchronisierter Marker ist lesbar. |

`experiment_passed` bewertet die ausgeführten Eingrenzungs- und Recovery-Prüfungen.
Es darf nicht ohne `open_findings` und `missing_capabilities` interpretiert werden:
Der MariaDB-Absturz und die fehlende physische Docker-Logmessung bleiben darin
explizit offen. Es gibt weder automatische Kundensperre/Recovery noch eine Aussage
über alle Datenbank-Arbeitslasten oder Stromausfallsicherheit. Der Restore nutzt
den vorhandenen globalen Betreiber-Owner; ein kundenspezifischer Export/Restore
ist damit noch nicht umgesetzt.

Der Backup-Fix bleibt in der Entwicklungsversion. Private Stable 2.9.6, Freeze-Tag,
Archivpaket und aktive Installation wurden nicht ersetzt. Die Verbesserung
verwendet den bestehenden Backup-Owner und veröffentlicht nur ein vollständig
gebautes, geprüftes Archiv per nicht überschreibendem Hardlink. Auch gleichnamige
vorhandene Dateien und Symlinks bleiben erhalten. Die unabhängig erneut geprüften
17 Backup/Restore-Regressionstests enthalten diese Kollisionsfälle. Gesamtsuite:
147 Tests, vier umgebungsabhängige Ausnahmen; zusätzlich alle 13 Installerprüfungen
als Root. Die unabhängige Luna-Prüfung meldete keine materiellen Befunde am Fix.
Python-/Shell-Syntax und Übereinstimmung der Quellhashes mit dem Abschlussbericht
wurden geprüft. Danach blieben keine Probe-Container oder Loop-Geräte zurück;
alle registrierten Mounts und Desktop-Exporte waren freigegeben. Die private
Installation meldete weiterhin Version 2.9.6, neun laufende Dienste und keine
Statusfehler. Doctor: null Fehler, nur die beibehaltenen Warnungen
`ui_default_password` und `ftp_all_domains`.

Docker dokumentiert die Rotation und die ausschließliche Verwaltung seiner
lokalen Logdateien durch den Daemon:
[Local logging driver](https://docs.docker.com/engine/logging/drivers/local/).
Deshalb greift die Probe weder auf den nativen WSL-Docker-Datenpfad zu noch bindet
sie das Desktop-Hostdateisystem ein, um die fehlende Byte-Messung zu umgehen.

## Ergänzung: Mount- und Anwendungs-Lifecycle

Die [Lifecycle-Probe](../tests/probe_customer_lifecycle.py) verwendet zwei weitere
synthetische 64-MiB-Dateisysteme. Testeigene systemd-Mount-/Service-Units liegen nur
unter `/run/systemd/system`, sind nicht für den Boot aktiviert und werden wieder
entfernt. Sie ändern keine vorhandenen Units oder das private Warmup. Der
[Ergebnisbericht](verification-records.md#b0-lifecycle-2026-11-02) enthält die Quellhashes,
Engine-/Image-Identitäten, Gegenproben und entfernten Testressourcen.
Der Abschlusslauf vom 02.11.2026 bestand alle 20 Prüfungen. Danach wurden die
Quellhashes abgeglichen und die Abwesenheit sämtlicher Test-Units, Container,
Mounts, Desktop-Exporte, Loop-Geräte und Scratch-Dateien nochmals separat geprüft.
Projektregression: 147 Tests, vier umgebungsabhängige Ausnahmen; Python-/Shell-
Syntaxprüfungen bestanden. Die Kernstrecke einschließlich der korrigierten
Bereinigung wurde unabhängig durch Luna geprüft. Die private Installation blieb
bei neun laufenden Diensten und Doctor mit null Fehlern/zwei bekannten Warnungen.

Compose bleibt für die Container zuständig. Der Test-Service führt Compose im
Vordergrund aus; systemd übernimmt Abhängigkeiten und Wiederholung bei Fehler.
Die Docker-Restart-Policy ist ausdrücklich `no`, damit Docker einen Start nicht
an der Host-Prüfung vorbei auslösen kann. `BindsTo` und `After` verbinden Dienst
und Mount; vor Compose werden Engine-ID, UUID, Loop-Backingfile, Mount-Flags,
Dateisystemgröße und Inodes geprüft. Im Container kontrolliert ein synthetischer
Start-Guard nochmals die wirksame Grenze und den Datenmarker, bevor HTTP startet.

| Gegenprobe | Beobachtetes Ergebnis |
|---|---|
| Beide Mounts fehlen beim Start | Service-Aktivierung hängt das jeweilige Image ein; erst danach antwortet die Anwendung mit ihrem eigenen Marker. Der gleichzeitige Mount-Snapshot zeigt unterschiedliche UUIDs und Loop-Geräte. |
| Erneut gestarteter aktiver Service | Gleiche Container-ID; kein unnötiger Neustart. |
| Anwendungsprozess A mit SIGKILL beendet | B beantwortet während A aus ist eine echte HTTP-Abfrage. systemd/Compose legt A neu an; Marker und Startzähler auf dessen Datenträger bleiben erhalten. |
| Mount A gezielt stoppen | Erst verschwindet der A-Container, danach der Host-Mount. B bleibt unter derselben ID erreichbar. |
| Backingfile A fehlt | Mount-/Service-Aktivierung scheitert ohne A-Container oder Schreibzugriff auf das darunterliegende Verzeichnis. |
| B-Dateisystem absichtlich bei A eingehängt | Die Host-Prüfung weist die falsche UUID/Zuordnung vor Compose ab, obwohl beide Dateisysteme dieselbe Kapazität besitzen. |
| Host-Prüfung absichtlich umgangen | Auf dem unbeschränkten Unterordner verweigert der Container-Guard den Anwendungsstart mit Exit 78. Das Unterverzeichnis bleibt unverändert. |
| Begrenztes Image danach wieder am selben Pfad eingehängt | `--force-recreate` allein behält im beobachteten Desktop-Verhalten die falsche Verzeichnisansicht. Der Guard verweigert erneut den Start. |
| Aktivierung über neuen Übergabepfad | Ein frisch registrierter Host-Bind-Pfad erhält die richtige begrenzte Sicht; Marker und Startzähler stimmen. Echtes Vollschreiben endet erneut mit `ENOSPC`; danach antworten A und B weiter. |

**Konsequenz des beobachteten Desktop-Caches:** Ein erneutes Mounten und
`compose up --force-recreate` mit derselben Source-Adresse reicht nicht immer aus.
Die Probe erzeugt deshalb nach erfolgreicher Host-Prüfung je Aktivierung einen
neuen Bind-Übergabepfad. Alte Desktop-Exporte werden für diesen positiven
Gegenversuch absichtlich noch nicht gelöscht. Der Erfolg hängt somit nicht von
einer internen Desktop-Cache-Bereinigung vor dem Start ab.

Die Bereinigung bleibt separat: alle Übergabepfade werden vor dem Einhängen
registriert; der absichtlich unbeschränkte Export wird zusätzlich über seinen
exakten Host-FSROOT erfasst. Nach dem Stoppen werden nur die registrierten
Test-Mounts/-Exporte entfernt. Unbekannte Referenzen oder veränderte Unit-Dateien
führen zum Erhalt der Testdateien und einem Bereinigungsfehler. Eine frühere
Probe hatte diesen Export übersehen; die unabhängige Prüfung erkannte den Rest.
Er wurde gezielt freigegeben, die Erfassung korrigiert und die ganze Sequenz erneut
ausgeführt. Die ursprünglichen `/tmp`-Berichte sind nach dem zwischenzeitlichen
WSL-Neustart nicht mehr vorhanden; der aktuelle Bericht enthält eine erneut
ausgeführte negative Cache-Gegenprobe und wird direkt im Repository gespeichert.

```bash
export DOCKER_HOST=unix:///mnt/wsl/docker-desktop/shared-sockets/guest-services/Ubuntu-24.04.docker.container-proxy.sock
python3 tests/probe_customer_lifecycle.py \
  --engine-id "${MEOWHOME_TEST_ENGINE_ID:?}" \
  --output /var/tmp/meowhome-b0-lifecycle-new-run.json
```

Das Ausgabeziel muss neu sein. SIGINT/SIGTERM lösen die Bereinigung aus; ein harter
Abbruch kann Test-Units und Referenzen zurücklassen. In diesem Fall nur anhand des
Run-Namens und der exakten registrierten Pfade aufräumen; Dateien erst nach dem
Stoppen der Units und Freigabe aller Mount-/Loop-Referenzen entfernen.

Dies ist weiterhin **kein installierter Host-Adapter**. Es fehlen die dauerhafte
Zuordnung zum künftigen Hosting-Register, Kapazitätsverwaltung, Begrenzung und
Freigabe alter Übergabepfade im Dauerbetrieb, ein behandelter Engine-Ausfall und
die Prüfung nach automatischem Windows-/WSL-Start. Die Probe registriert keine
neue privilegierte Control-Route und schaltet keine Kunden frei. Der zwischen den
Tests beobachtete neue WSL-Boot-ID ist kein automatischer Boot-Abnahmenachweis.

Die eingesetzten Mechanismen sind dokumentiert bei
[systemd: BindsTo/After](https://www.freedesktop.org/software/systemd/man/255/systemd.unit.html),
[Docker: Prozessmanager und Restart-Policies](https://docs.docker.com/engine/containers/start-containers-automatically/)
und [Compose: bind.create_host_path](https://docs.docker.com/reference/compose-file/services/#long-syntax-5).
`create_host_path: false` vermeidet das automatische Anlegen fehlender Quellen;
die zusätzliche Identitätsprüfung bleibt für bereits vorhandene falsche Pfade nötig.

Docker beschreibt `isolated` als internen Gateway-Modus ohne Bridge-Hostadresse:
[Gateway modes](https://docs.docker.com/engine/network/port-publishing/).
Docker Desktop vermittelt Host-Bind-Mounts über seine VM; deshalb wurden Größe,
Inodes und tatsächliche Schreibgrenzen im Container geprüft:
[Bind mounts](https://docs.docker.com/engine/storage/bind-mounts/).
Die vorab belegten Dateien sind kein Nachweis reservierter Windows-Kapazität:
WSL nutzt ein dynamisch wachsendes VHD, dessen angezeigte Maximalgröße die freie
physische Hostkapazität überschreiten kann.
[Microsoft: WSL disk space](https://learn.microsoft.com/en-us/windows/wsl/disk-space).

## Ergänzung: echte Web-, SQL- und FTPS-Netzpfade

Die [Netzwerkprobe](../tests/probe_customer_network.py) und ihr
[FTPS-Helfer](../tests/probe_customer_ingress.py) verbinden die eingefrorenen
Apache-, PHP-, MariaDB- und FTP-Images mit synthetischen Kunden A/B. Pro Kunde
werden 64 MiB Webdaten, 16 MiB Socket-Dateisystem und 256 MiB Datenbank vorab
belegt, insgesamt 672 MiB. Das ist weiterhin ein isolierter Testaufbau.
Der [Abschlussbericht vom 02.11.2026](verification-records.md#b0-network-2026-11-02) enthält
53 bestandene Prüfungen, Quell-/Image-Identitäten, effektive Mounts und einzelne
TCP-Verbindungsergebnisse. `missing_capabilities` bleibt ausdrücklich gesetzt.

PHP und MariaDB laufen ohne Netzanschluss. Apache erreicht nur den eigenen FPM-
Socket; PHP besitzt zusätzlich den eigenen SQL-Socket. SQL-Zugang erfolgt mit
einem kundenspezifischen Anwendungsbenutzer. Apache erhält keinen Datenbank-
Socket, MariaDB keinen Webroot. Der gemeinsame Apache-Eingang besitzt keine
Kundendateien und lauscht nur auf seiner äußeren IPv4-/IPv6-Schnittstelle.
Die getrennten internen Web-Netze besitzen den Gateway-Modus `isolated`.

Direkte Portveröffentlichung auf einem solchen isolierten Netz ergab im
Vorversuch keine wirksame Portbindung. FTPS nutzt deshalb hier je Kunde einen
testweisen TCP-Relay mit genau zwei festen Zielen: Steuerport und ein Passivport.
Nur der Relay besitzt ein äußeres Netz; sein Listener ist ausschließlich dort
gebunden. Die Hostports werden ausschließlich an `127.0.0.1` veröffentlicht und
die tatsächliche Docker-Bindung wird geprüft. Das ist **kein Produktions-Gateway**.

| Pfad oder Gegenprobe | Beobachtetes Ergebnis |
|---|---|
| HTTP vom nativen Windows-Python-Client und vom normalen Docker-Beobachter | Beide Hostnamen liefern über Eingang → Apache → FPM → SQL ihren eigenen Datenmarker. Eigene Inserts werden anschließend direkt in der Datenbank zurückgelesen. |
| SQL-Anwendungsrechte | Eigene Tabelle anlegen/löschen funktioniert. Lesen von `mysql.user`, globale Grants, `FILE`-Export und Benutzeranlage werden mit Berechtigungsfehlern abgelehnt. PHP hat kein Root-Datenbankpasswort in seiner Umgebung. |
| FTPS vom Windows-Host und vom Docker-Beobachter | Für beide Kunden funktionieren LIST, verschlüsselter Upload und Download mit übereinstimmendem SHA-256. Die jeweils fremden Zugangsdaten werden an beiden Endpunkten mit 530 abgelehnt. |
| Gemeinsamer FTP/PHP-Dateizugriff | PHP liest den Hash der FTP-Datei; UID/GID sind 23001 beziehungsweise 23002. Vererbte Kunden-ACL ergibt 0660, ohne Zugriffsrechte für sonstige Benutzer. |
| Ausgehende Verbindungen | Echtes PHP, ein Client im Web-Netznamespace und Python im FTP-Container erreichen weder fremdes Web/FTP, Control, Betreiber-UI, veröffentlichten Host-Testport noch die geprüften Internetziele. Alle als Beleg verwendeten numerischen IP-/Port-Ziele besitzen eine erfolgreiche Gegenprobe. |
| Rückweg zum gemeinsamen Eingang | Kunden-Web erreicht den Listener nicht über dessen interne IPv4-/IPv6-Adresse. FTP erreicht weder Steuer- noch Datenlistener seines Relays über dessen interne IPv4-Adresse. |
| Private Installation | Vorher-/Nachher-IDs und Laufzustände aller neun Dienste stimmen überein. Nach Bereinigung: Status ohne Fehler; Doctor 0 Fehler, nur `ui_default_password` und `ftp_all_domains`; Version 2.9.6. |

Ein DNS-Ergebnis qualifiziert nicht automatisch alle zurückgegebenen Adressen.
Jede Adresse wird einzeln positiv geprüft. Die von `host.docker.internal`
gelieferte IPv6-Adresse war für die beiden nur an IPv4 veröffentlichten Hostports
nicht erreichbar. Sie steht unter `unqualified_destinations` und zählt **nicht**
als Isolationsnachweis. Interne Web-/Eingangsadressen und die erreichbaren
Internetzieladressen wurden dagegen auch mit IPv6 geprüft.

Die Grenzen dieses Ergebnisses sind wesentlich: kein LAN-/Internet-Eingangstest,
keine öffentliche Zertifikatsprüfung, kein IPv6-FTPS-Eingang, kein FTP-Parallelitäts-
oder Auslastungsnachweis und keine vollständige UDP-/DNS-/Egress-Abnahme. FTPS
verwendet ein synthetisches selbstsigniertes Zertifikat mit absichtlich
deaktivierter Zertifikatsvalidierung im Testclient. Der FTP-Container besitzt für
seinen bestehenden Startpfad eine schreibbare Container-Schicht; deren harte
Speicherbegrenzung wird hier nicht nachgewiesen. Die Relays und der Eingang werden
testweise gestartet, ohne Produktionsüberwachung oder Wiederanlaufvertrag.
Updates und ausgehende Kunden-APIs sind mit PHP ohne Netzanschluss weiterhin
nicht freigegeben. Die bereits beschriebenen Storage-/Boot-/Kapazitätslücken
bleiben offen; dies ist keine vollständige B0- oder Kundenabnahme.

Während der Testentwicklung wurden falsche Harness-Annahmen korrigiert: 0664
statt der tatsächlich beabsichtigten Kundenrechte 0660, Vermischung von Windows-
und Container-Client sowie von eingefrorenen Images geerbte private Compose-
Projektlabels. Testcontainer erhalten jetzt explizit ihren eigenen Projektnamen;
der Abschlussbericht speichert zusätzlich beide privaten Zustandslisten. Die
private Installation wurde dafür nicht neu gestartet oder angepasst.

Nach dem Abschlusslauf wurden die Quellhashes abgeglichen und getrennt nochmals
das Fehlen von Probe-Containern, Netzen, Mounts, Desktop-Exporten, Loop-Geräten und
Scratch-Verzeichnis geprüft. Alle registrierten Exporte waren freigegeben.
Die vorhandene Regression-Suite bestand mit 147 Tests und vier
umgebungsabhängigen Ausnahmen; Python-/Shell-Syntaxprüfungen bestanden.
Eine unabhängige Luna-Prüfung der Quellen und Rohdaten meldete nach Korrektur
der Testfehler keine weiteren materiellen Befunde innerhalb dieses Umfangs.

```bash
export DOCKER_HOST=unix:///mnt/wsl/docker-desktop/shared-sockets/guest-services/Ubuntu-24.04.docker.container-proxy.sock
python3 tests/probe_customer_network.py \
  --engine-id "${MEOWHOME_TEST_ENGINE_ID:?}" \
  --windows-python "${WINDOWS_PYTHON:?}" \
  --output /var/tmp/meowhome-b0-network-new-run.json
```

Nur als WSL-Root, Ausgabeziel muss neu sein, mindestens 2 GiB freier WSL-Speicher.
Ohne `--windows-python` wird der native Host-Client nicht geprüft und der Bericht
weist die fehlende Fähigkeit aus. Kein Image-Pull, keine Firewalländerung und
kein Neustart vorhandener Dienste. Das Testmodul verwendet die vorhandene
begrenzte Storage-/Cleanup-Probe; es wird nicht durch den Installer ausgeliefert.

Die eingesetzten Socket-Transporte sind dokumentiert bei
[PHP-FPM: listen](https://www.php.net/manual/en/install.fpm.configuration.php)
und [Apache: mod_proxy_fcgi](https://httpd.apache.org/docs/2.4/mod/mod_proxy_fcgi.html).
Die Bridge-Grenzen und Veröffentlichungswege beschreibt
[Docker: bridge networking](https://docs.docker.com/engine/network/drivers/bridge/).

## Ergänzung: begrenzter FTP-Systemzustand

Der [Folgelauf vom 03.11.2026](verification-records.md#b0-ftp-state-2026-11-03) bestand
89 Prüfungen einschließlich der vorigen HTTP-/SQL-/FTPS-Netzstrecke. Er schließt
die dort noch offene schreibbare FTP-Container-Schicht im **Testaufbau**:
Das Root-Dateisystem ist jetzt schreibgeschützt. Notwendige Startdateien liegen
in einem eigenen 16-MiB-ext4-Dateisystem mit 2.048 Inodes pro Kunde. Das Image
liefert dafür seine unveränderten `/etc`-Ausgangsdateien; der vorhandene
Entrypoint übernimmt weiterhin UID/GID-Zuordnung, PAM und vsftpd-Konfiguration.
Es gibt keine zweite Benutzerverwaltung und keine Änderung am Produkt-Entrypoint.
Die Datenimages des gesamten Versuchs belegen jetzt insgesamt 704 MiB.

| Schreibbereich | Wirksame Grenze im FTP-Container |
|---|---|
| `/etc` einschließlich synthetischer FTP-Auth | 12.038.144 nutzbare Dateisystem-Bytes aus 16 MiB Image, 2.048 Inodes |
| `/var/www` | bisheriges eigenes Web-Dateisystem, 62.607.360 Bytes, 1.024 Inodes |
| `/tmp`, `/var/log` | jeweils 4 MiB tmpfs |
| `/run`, `/srv/ftp`, `/dev/shm` | jeweils 1 MiB tmpfs |
| `/dev` | Dockers standardmäßiges 64-MiB-tmpfs |

Der Test inventarisiert alle wirksamen schreibbaren Mounts anhand von
`/proc/self/mountinfo`. Zusätzliche gewöhnliche Schreibdateisysteme führen zum
Abbruch. Die Kernel-Schnittstellen proc/devpts/mqueue werden separat eingeordnet.
Überdeckte `/proc`-Dateien zählen nur dann als Docker-Nullmasken, wenn der Pfad
in `MaskedPaths` steht **und** tatsächlich ein Zeichengerät mit Nummer 1:3 ist.
Diese Metadaten bleiben im Bericht erhalten. Schreibversuche auf `/`, `/usr`,
`/var`, Zertifikat sowie die von Docker verwalteten Hosts-/Hostname-/Resolver-
Dateien wurden mit `EROFS` verweigert. Die tatsächliche FTP-Identität bleibt
23001:23001 beziehungsweise 23002:23002.

Die sieben System-Schreibbereiche von A wurden einzeln mit ausschließlich einer
synthetischen Testdatei bis `ENOSPC` gefüllt. Während die jeweilige Datei den
Platz noch belegte, konnte B über FTPS hoch- und herunterladen; Hash und Host-
Datei stimmten. Nach gezieltem Entfernen dieser Datei konnte A ebenfalls wieder
hoch- und herunterladen. `/var/www` wurde hier nicht nochmals vollgeschrieben;
diesen getrennten Nachweis enthält bereits der erste B0-Lauf.

Anschließend wurde nur FTP A neu gestartet. Sein ursprünglicher Login und die
hochgeladene Datei blieben nutzbar; Marker in allen sechs tmpfs-Mounts verschwanden.
UID/GID, wirksame Mount-Grenzen und Schreibschutz wurden danach erneut gemessen.
Bs Container-ID und Startzeit blieben unverändert und sein Download funktionierte.
Private MeowHome-Container wurden weder ersetzt noch neu gestartet.

Die Freigabe aller Probe-Container, Netze, Mounts, Desktop-Exporte, Loop-Geräte
und des Scratch-Verzeichnisses wurde nach dem Lauf separat geprüft. Quellhashes
stimmen mit dem Bericht überein. Regression: 147 Tests mit vier bekannten
umgebungsabhängigen Ausnahmen; Python- und Shell-Syntaxprüfungen bestanden.
Die private Installation bleibt 2.9.6 mit neun laufenden Diensten, ohne
Statusfehler und mit den zwei beibehaltenen Doctor-Warnungen.
Eine frische unabhängige Luna-Prüfung von Code und Rohdaten meldete keine
materiellen Befunde innerhalb dieses Testumfangs.

Die Aussage gilt für die gemessenen Byte-Grenzen und den gezielten Neustart.
Sie ersetzt weder einen gleichzeitigen Gesamtlast-/Inode-Angriff auf alle tmpfs
noch die physische Docker-Logmessung, ein Host-Kapazitätsbudget oder den
automatischen Wiederanlauf. Die Fülldatei unter `/var/log` prüft dessen
Dateisystemgrenze, nicht den Log-Daemon oder eine Anmeldung von A bei vollem Log.
Die `/etc`-Kopie ist eine Testkonfiguration; dauerhafte Erzeugung, Aktualisierung
und Recovery gehören weiterhin in den noch fehlenden Host-/Provisionierungs-
Adapter. Öffentlicher Eingang, Zertifikatsvalidierung, Egress und die übrigen
B0-Grenzen bleiben offen. Die Wiederholung verwendet denselben Netzwerk-
Probenbefehl wie oben mit einem neuen Ausgabeziel.

Grundlagen: [Docker: read-only root filesystem](https://docs.docker.com/reference/cli/docker/container/run/),
[Docker: tmpfs](https://docs.docker.com/engine/storage/tmpfs/),
[Debian: usermod](https://manpages.debian.org/bookworm/passwd/usermod.8.en.html).

## Block-Volumes ohne Desktop-interne Bereinigung (09.11.2026)

Docker Desktop bleibt die verbindliche Zielplattform. Die private Installation
verwendet weiterhin ihre bisherigen WSL-Bind-Mounts. Für neue isolierte
Kundenspeicher wurde ein anderer Übertragungsweg getestet: WSL hält vorab belegte
ext4-Dateien und ordnet ihnen Loop-Geräte zu; Dockers `local`-Volume-Treiber mountet
diese Blockgeräte direkt mit `type=ext4` und `nosuid,nodev,noexec`. Dabei entsteht
kein WSL-Verzeichnis-Bind-Export des Kundendateisystems.

Der [Versuch](../tests/probe_customer_block_volume.py) und sein
[Rohbeleg](verification-records.md#b0-block-volume-2026-11-09) zeigen:

- Zwei 64-MiB-Dateien liefern jeweils 62.607.360 nutzbare Dateisystem-Bytes und
  1.024 Inodes; Schreibprozesse laufen mit getrennten UIDs 23001/23002.
- A endet bei 60.817.408 geschriebenen Bytes mit `ENOSPC`; B schreibt weiter.
- Nach Freigabe der Fülldatei endet A bei 1.012 zusätzlichen leeren Dateien mit
  `ENOSPC`, während seine Markierung erhalten bleibt.
- Drei neue Zuordnungen zwischen `/dev/loop2` und `/dev/loop4`, jeweils nach
  Container-/Volume-Abbau und Detach, liefern wieder die Markierung von A.
  Ein eigenes Testgerät belegt die vorherige Gerätenummer als Gegenprobe.
- Die Markierung von B bleibt erhalten. Alle Testcontainer, Volumes und
  Loop-Zuordnungen wurden über ihre regulären Schnittstellen freigegeben;
  die großen Testdateien wurden entfernt. Die neun privaten Container behalten
  IDs, Laufzustand und Startzeit.

Der erste erweiterte Test hatte einen Fehler in der Gegenprobe: `losetup --find`
reservierte nicht zwingend die gerade freigegebene Gerätenummer. Er wurde
vollständig bereinigt. Der abschließende Lauf reserviert genau diese freie Nummer
mit einem eigenen Testgerät und besteht alle neun Prüfungen. Der erste Lauf ist
kein Abnahmenachweis.

Das ist ein Teilnachweis für einen neuen Speicheradapter, noch keine installierte
Laufzeit. Docker-/WSL-Neustart, automatische Reihenfolge vor Containerstart,
UUID-/Backingfile-Prüfung und Wiederanlauf bei Unterbrechung müssen für diesen
neuen Weg separat geprüft werden. Loop-Nummern sind flüchtig und dürfen nie die
persistente Kundenidentität ersetzen. Automatischer Containerstart vor
verifizierter Zuordnung wäre unsicher. Betreiber-Dateizugriff, Backup/Restore,
FTP/PHP/MariaDB und Gesamtbudgets sind noch mit diesem Adapter zu integrieren.
Die früheren Neustartbelege des Bind-Mount-Prototyps ersetzen diese Prüfung nicht.

Grundlage: [Docker: Volumes / Block storage devices](https://docs.docker.com/engine/storage/volumes/).
Docker dokumentiert das Verfahren als Beispiel, nicht als allgemeine Empfehlung.
Die Eignung wird deshalb für diese konkrete Desktop-/WSL-Laufzeit geprüft.

### Container-Hilfsdienst und vorbereiteter Neustarttest

Ein weiterer Lauf desselben Versuchs verwendet `--container-loop-helper`.
Attach/Detach erfolgen dabei in kurzlebigen Testcontainern mit `SYS_ADMIN` und
`MKNOD`, `/dev/loop-control` und der Gerätefreigabe `b 7:* rwm`. Sie erhalten nur
ein einziges eigenes Scratch-Verzeichnis, keine Netzverbindung, keinen
Docker-Socket und kein `--privileged`. Root-Dateisystem, CPU, RAM und PIDs sind
begrenzt. Detach prüft die Geräte-/Inode-Identität des Backingfiles per Kernel-IOCTL.
Diese Rechte sind weiterhin weitreichend und gehören ausschließlich in den
vertrauenswürdigen Speicheradapter, niemals in Kundencontainer.

Der [Rohbeleg](verification-records.md#b0-block-helper-prepared-2026-11-09) enthält elf
bestandene Prüfungen einschließlich erneut gelesener A/B-Markierungen, erhaltener
UIDs 23001/23002 und Modus 2770, beider Speichergrenzen, Gerätewechsel und sauberem
Abbau aller Testcontainer, Volumes und Loop-Zuordnungen. Zwei detached Image-Dateien
mit zusammen 128 MiB wurden für den angefragten Neustart unter
dem privaten Testpfad aufbewahrt. Die SHA-256-Werte stehen im
Beleg. Dieser Vorbereitungslauf war ein Wiederanlauf **ohne** Kernelneustart
(`kernel_restarted=false`). Die Images wurden nach dem nachfolgenden Test vom
10.11.2026 entfernt; das Verzeichnis mit seinem Prüfbeleg bleibt erhalten.

Ein vorausgehender Resume-Test scheiterte im Testaufbau: Die Initialisierung
versuchte, ein bereits dem Kunden gehörendes Verzeichnis erneut als root ohne
`FOWNER` zu chmoden. Resume initialisiert Eigentümer jetzt nicht erneut, sondern
prüft die erhaltenen Werte. Die beiden alten Testimages wurden nach Hash- und
Detach-Prüfung gezielt entfernt; der endgültige neue Lauf bestand.

Der nachfolgende Befehl war für den freigegebenen Neustart vorbereitet und wurde
am 10.11.2026 mit einem entsprechend datierten Ausgabeziel ausgeführt. Er ist
ein Ausführungsbeleg; der inzwischen entfernte Datenbestand kann nicht erneut
verwendet werden. WSL-root verwendet den ausdrücklich gesetzten Desktop-
`DOCKER_HOST` und kein `DOCKER_CONTEXT`. Das Programm verlangt
unveränderten Quellcode, Engine-/Image-Identität, Adapter, Verzeichnis und
Backingfile-Hashes. Nach erfolgreichem Resume ohne `--keep-restart-data` entfernt
es die beiden synthetischen Images; Private Stable bleibt außerhalb des Fixtures.

```bash
python3 tests/probe_customer_block_volume.py --container-loop-helper \
  --resume /var/tmp/meowhome-block-helper-restart-prepared-20261109.json \
  --engine-id "${MEOWHOME_TEST_ENGINE_ID:?}" \
  --output /var/tmp/meowhome-block-helper-after-reboot-20261109.json
```

Compose bleibt der Lifecycle-Owner. Ein späterer Speicheradapter braucht feste
semantische Operationen, Verifikation und Wiederanlauf über das Hosting-Modul.
Kundencontainer dürfen nach einem Engine-Neustart nicht vor der geprüften
Zuordnung selbsttätig starten. `depends_on` allein beweist diese Reihenfolge nicht.
Weder ein installierter Adapter noch ein automatischer Bootpfad ist mit diesem
Hilfsdienst-Versuch bereits implementiert.

### Docker-Desktop-/WSL-Neustart mit Block-Hilfsdienst (10.11.2026)

Nach ausdrücklicher Freigabe wurden der native Docker-Dienst und Docker Desktop
geordnet gestoppt, WSL heruntergefahren und Docker Desktop wieder gestartet.
Die Prüfung bestätigte einen neuen WSL-Kernelstart und dieselbe Docker-Engine.
Der Windows-Host wurde nicht neu gestartet.

Der [Fortsetzungsbeleg](verification-records.md#b0-block-helper-after-reboot-2026-11-10)
enthält elf bestandene Prüfungen: identische Dateihashes vor dem Einhängen,
beide Datenmarker, UIDs 23001/23002 und Modus 2770, je 62.607.360 Bytes und
1.024 Inodes, tatsächliches Byte-/Inode-`ENOSPC`, B-Schreiben bei vollem A sowie
drei neue Loop-Zuordnungen. Container, Volumes und Loop-Referenzen wurden
regulär entfernt, anschließend beide Image-Dateien. Kein Desktop-interner
Exportpfad wurde verändert. Das Scratch-Verzeichnis mit `receipt.json` bleibt.

Der Betreiber prüfte nach dem Neustart die private Installation und die vorher
laufenden Dienste. Die Messergebnisse zum Kundendateisystem stehen im Abschnitt oben.

Eine frische unabhängige Luna-Prüfung von Quellhashes und Rohbelegen fand keinen
Widerspruch innerhalb dieser Grenze. Der Nachweis ist ein manuell gestarteter
Resume synthetischer Daten nach Kernelneustart. Installierter Speicheradapter,
automatische Kunden-Startreihenfolge, Kundendienste und Produktionsfreigabe
bleiben gesonderte Aufgaben; der private Stable-Stand wurde nicht aktualisiert.

### Interner Speicheradapter für bestehende Images (10.11.2026)

Historischer Stand `02e3dc8`: Die folgenden Aussagen und Quellhashes gehören
zum damaligen Adapter ohne Image-Vorbereitung. Der Rohbeleg bleibt unverändert;
der anschließende Abschnitt beschreibt die aktuelle Erweiterung.

[`hosting_storage.py`](../assets/tools/hosting_storage.py) stellt intern
`inspect`, `attach` und `detach` für einen `StorageSpec` aus Ressourcen-ID,
Dateisystem-UUID, Größe und Inode-Limit bereit. Der Adapter prüft bestehende
ext4-Images und die Kernel-Zuordnung anhand der Backingfile-Geräte-/Inode-Identität.
Er formatiert oder löscht keine Images und übernimmt weder Docker- noch
Compose-Lifecycle. Er ist nicht installiert und besitzt keinen CLI-/HTTP-Zugang.
Die Superblock-Prüfung ersetzt keine vollständige Dateisystemprüfung.

Der [disposable Versuch](../tests/probe_hosting_storage_adapter.py) und sein
[unveränderter Rohbeleg](verification-records.md#storage-adapter-2026-11-10) enthalten zehn
bestandene Prüfungen: Geometrie/UUID, Ablehnung einer fremden UUID, Attach,
Wiederverwendung genau einer Zuordnung durch einen neuen Hilfscontainer,
Lesen/Schreiben, zweimal ausdrücklich noch belegtes Detach mit erhaltenen Daten,
Detach nach Freigabe des Verbrauchers und wiederholtes Detach als No-op.
`cleanup_errors` ist leer; IDs, Namen und Laufzustände der privaten Container
blieben laut Vorher-/Nachher-Vergleich unverändert. Der Quellhash von Adapter
und Probe stimmt jeweils mit dem Rohbeleg überein. Der Rohbeleg selbst hat SHA-256
`222177eb9448c97ad883b8323b6bd7e1e0b499920799350423fe69163671bdcf`.

Detach klassifiziert auch einen fehlgeschlagenen `losetup`-Aufruf anhand des
danach beobachteten Kernels: fehlende Zuordnung bedeutet Erfolg, eine passende
AUTOCLEAR-Zuordnung bedeutet weiterhin belegt, eine unverändert aktive Zuordnung
einen Fehler. Berechtigungsfehler gelten nicht als Freigabe. Die fokussierten
14 Unit-Tests bestanden nach dieser Korrektur; der reale Beleg prüft den
belegten Pfad und seine Wiederholung, nicht jede simulierte Fehlerursache.

Wiederholung als WSL-root im Repository, mit ausdrücklicher Engine-Auswahl:

```bash
unset DOCKER_CONTEXT
export DOCKER_HOST=unix:///mnt/wsl/docker-desktop/shared-sockets/guest-services/Ubuntu-24.04.docker.container-proxy.sock
python3 -m tests.probe_hosting_storage_adapter \
  --engine-id "${MEOWHOME_TEST_ENGINE_ID:?}" \
  --output /var/tmp/meowhome-storage-adapter-repeat.json
```

Dieser Teilnachweis betrifft synthetische Daten auf der ausgewählten Desktop-
Engine. Provisionierung, Registry-Anbindung, installierter Hostadapter,
automatischer Bootpfad und Kunden-/Produktionsabnahme bleiben offen. Die private
Installation wurde dafür nicht aktualisiert.

### Registerbindung und Image-Vorbereitung (10.11.2026)

Historischer Zwischenstand `dd469bd`: Dieser Lauf verwendete die interne
Vorbereitung vor dem nachfolgend ergänzten installierten Compose-Hilfsdienst.

Schema 4 bindet über `hosting.py` pro gesperrtem Kunden eine unveränderliche
Speicherdefinition. `hosting storage-reserve` und `hosting storage` reservieren
beziehungsweise lesen nur Registerdaten; kein Docker-Aufruf oder Image entsteht.
Der Installer paketiert jetzt auch `hosting_storage.py` für Tools/UI/Control,
ohne Kundenbetrieb oder einen installierten Provisionierungsdienst einzuschalten.

Das interne `prepare` verwendet volle Vorbelegung, feste ext4-Parameter und
eine atomare Link-Veröffentlichung ohne Überschreiben. Finale Images werden
nicht neu formatiert. Zurückgelassenes Staging muss Identität/Geometrie, volle
Allokation und read-only `e2fsck` bestehen; beschädigtes oder unvollständiges
Staging verlangt Betreiber-Recovery. Das ist kein allgemeiner Reparaturpfad.

Der [neue Rohbeleg](verification-records.md#storage-binding-2026-11-10) enthält 15 bestandene
Prüfungen: die bisherigen zehn sowie stabile Registeridentität bei Wiederholung,
verweigerte Kundenaktivierung, volle Image-Allokation und byte-identische
Wiederholung eines finalen Images sowie Wiederaufnahme vollständigen Stagings.
Die Vorbereitung lief als WSL-root; Attach/Detach weiterhin in eingeschränkten
Hilfscontainern. `cleanup_errors` ist leer, der private Containervergleich
unverändert. Adapter-, Hosting- und Probe-Quellhash stimmen mit dem Beleg überein.
SHA-256 des unveränderten Rohbelegs:
`ecdf9a58e31ccb0fa69a113198514d959705b4aabf077a0f8965d5b42c050192`.

Die WSL-Suite bestand mit 275 Tests, vier übersprungenen Fällen; die zusätzliche
CLI-/Installer-Prüfung mit 37 Tests und zwei übersprungenen Fällen. Eine frische
unabhängige Sol-Prüfung meldete bei 31 bestandenen Tests keine Findings innerhalb
dieses Umfangs. Der obige Wiederholungsbefehl verwendet jetzt die erweiterte
Probe; für ein neues Ergebnis ist ein neues Ausgabeziel zu wählen.

Ein Kundendateisystem soll Web, Datenbank, Logs und FTP gemeinsam begrenzen;
ein separates Backupbudget, UID-/Host-Allokationspolitik und Dienstbindung sind
noch offen. Die Probe installiert keinen Hostadapter und beweist keinen
automatischen Bootpfad oder Kunden-/Produktionsbetrieb. Private Stable und
laufende Dienste wurden für diese Erweiterung nicht geändert.

### Installierter Vorbereitungs-Hilfsdienst (10.11.2026)

Der Installer liefert jetzt den Compose-Dienst `storage` im standardmäßig
ausgeschalteten Profil `hosting-maintenance`. Sein fester interner JSON-Vertrag
bietet semantische Speicheroperationen statt Shell-/Docker-Durchreichung.
Er besitzt weder HTTP- noch Netzwerkzugang oder Docker-Socket. Als einziger
Projektbestand wird `.hosting-storage` eingehängt, ausdrücklich nicht `state`.
Read-only Root-Dateisystem und Ressourcenlimits begrenzen den Container;
`SYS_ADMIN`, `MKNOD` und Loop-Gerätezugriff bleiben trotzdem eine weitreichende
vertrauenswürdige Betreibergrenze.

Die rootpflichtige CLI `hosting storage-prepare` verwendet ausschließlich eine
vorhandene Registerdefinition eines gesperrten Kunden. Multi-Modus, expliziter
Betreiber-Engine-Pin und kanonischer WSL-Projektpfad werden vorab geprüft.
Nur `prepare` wird über den installierten Compose-Dienst aufgerufen. Die CLI
hängt kein Image an, aktiviert keinen Kunden und startet keine Backends.
Das [Betreiberbeispiel](MULTITENANCY.md#installierte-image-vorbereitung-vom-10112026)
setzt eine bewusste Engine-/Endpoint-Konfiguration voraus und setzt keinen Pin
automatisch.

Der [neue Versuch](../tests/probe_hosting_storage_install.py) und sein
[Rohbeleg](verification-records.md#storage-installed-2026-11-10) bestehen sieben Prüfungen:
frische Installation, ausschließlich Speicher-Mount ohne Netzwerk, falsche
Engine vor Verzeichniserzeugung verweigert, tatsächlich über das frisch gebaute
Compose-Image vorbereitetes 64-MiB-Dateisystem mit 1.024 Inodes, byte-identische
Wiederholung, weiterhin gesperrter Kunde und entfernter Einmalcontainer.
Alle acht Quellhashes stimmen mit dem Beleg überein. SHA-256 des unveränderten
Rohbelegs: `15009face5f2da52dd5ef7fa05f4a9b3df737f47d50eebb682c9ded8fce3cb32`.
Container, erzeugtes Helper-Image und Datenimage wurden gezielt bereinigt;
`cleanup_errors` ist leer, die private Containeraufnahme unverändert.
Das private Fixture-Verzeichnis mit Konfiguration bleibt erhalten.

Die WSL-Suite besteht mit 290 Tests und vier übersprungenen Fällen. Eine frische
unabhängige Sol-Prüfung meldete nach 15 bestandenen Tests keine Findings innerhalb
dieses Umfangs. Kein Dienst der privaten Stable-Installation wurde aktualisiert.

`.hosting-storage` ist privater persistenter Datenbestand. Das bestehende globale
Projekt-Backup nimmt ihn bereits auf; kundenbezogene Quieszenz, konsistentes
Image-Backup/Restore und Hostbudgets sind dadurch nicht bewiesen. Ebenso offen
bleiben Backend-Bindung, produktiver Attach-/Detach-Ablauf, automatische Loop-
Zuordnung vor Kundenstart und Kunden-/Produktionsabnahme.

### Interne Initialisierung des Kundendateisystems (10.11.2026)

Historischer Teilnachweis vor dem unten beschriebenen installierten Aufrufer.

`StorageAdapter.initialize_layout` verifiziert vor dem Schreiben die exakte
Loop-/Backingfile-Zuordnung, ext4-Root-Inode/Gerät und einen exakten rw-Mount mit
`nosuid,nodev,noexec`. Alle Pfadkomponenten werden ohne Symlink-Folgen geöffnet;
der Dateisystemroot muss 0:0 gehören und Gruppen-/Andere-Schreiben ausschließen.
Feste Verzeichnisse tragen Kundenrechte 2770 (`web`, `db`, `run/fpm`, `run/sql`,
`logs/web`, `logs/php`, `logs/db`); `run`/`logs` bleiben 0:0/0755,
`logs/ftp` 0:0/0750 und `ftp-etc` 0:0/0700. Der Identitätsmarker wird atomar
veröffentlicht, danach bestätigt ein Ready-Marker den Abschluss. Fertige Layouts
werden nur validiert; Identitätswechsel oder Drift führen zur Verweigerung.
Es entstehen keine Betriebssystemkonten oder rekursiven Eigentümerwechsel.

Der [unveränderte Rohbeleg](verification-records.md#storage-layout-2026-11-10) enthält 21
bestandene Prüfungen einschließlich echter Stat-Rücklesung für UID/GID 23001,
Modus 2770 und geschützte Root-Verzeichnisse/Marker, unveränderter Wiederholung,
verweigerter Umbindung auf 23002, erhaltener Daten und der bisherigen
Subpath-/Detach-Gegenproben. `cleanup_errors` ist leer, die private
Containeraufnahme unverändert. Adapter-/Probe-Quellhash passen zum Beleg.
SHA-256 des Rohbelegs:
`aa98345a7c4435ffd5de677587fc30957f3480f9579222c00264222107172ad6`.

Der erste reale Versuch scheiterte an der Layout-Validierung, weil dem
Initialisierungsfixture `FSETID` fehlte. Er hatte leere Cleanup-Fehler und ließ
die private Containeraufnahme unverändert, zählt aber nicht als Abnahme.
Nur das endgültige Fixture erhielt neben den Loop-Rechten `CHOWN`, `FOWNER`,
`FSETID` und `DAC_READ_SEARCH`. Der installierte Helper behält ausschließlich
`SYS_ADMIN`/`MKNOD` und besitzt keinen Layout-Dispatch; die CLI ebenfalls nicht.
Die akzeptierte Probe verwendet den oben gehashten aktuellen Quellstand.

Die normale WSL-Suite bestand mit 313 Tests und 16 Skips, darunter zwölf neue
rootpflichtige Layoutfälle. Die fokussierte Root-Prüfung von Storage/Layout
bestand mit 33 Tests; eine frische unabhängige Sol-Prüfung bestand ebenfalls
mit 33 Tests und bestätigte die Quellhashes. Die vollständige Suite allein
ersetzt die Root-Prüfung deshalb nicht.

Der künftige physische Aufrufer muss Hosting-Identitäten auflösen und Host-/
Betreiber-/Image-Kollisionen erneut prüfen. Generierte Dienste, installierter
Layout-Aufruf, automatischer Bootpfad und Kunden-/Produktionsbetrieb sind mit
diesem internen Teilnachweis nicht implementiert. Private Stable bleibt unverändert.

### Interner Runtime-Renderer mit A/B-Diensten (10.11.2026)

Historischer Renderer-Teilnachweis vor dem installierten Vorbereitungsschritt.

Der reine interne `hosting_runtime.render_runtime` erzeugt aus kanonischen
Registerdatensätzen und unveränderlichen Image-IDs Compose-/Apache-/FPM-Daten.
Er schreibt keine Konfiguration und besitzt keinen installierten Aufrufer oder
Aktivierungspfad. Rollenbezogene Subpath-Mounts und Kunden-UID/GID begrenzen die
Dateisystemsicht. Apache nutzt ein eigenes internes Kundennetz, PHP/SQL kein
Netz; FPM/SQL verwenden Unix-Sockets. Veröffentlichte Ports und automatischer
Restart fehlen, `.htaccess` bleibt erhalten.

Der [disposable Versuch](../tests/probe_hosting_runtime_render.py) und sein
[unveränderter Rohbeleg](verification-records.md#runtime-render-2026-11-10) bestehen 25
Prüfungen: getrennte A/B-Service-/Volume-/Netznamen, tatsächliche Container-
Grenzen, finale SQL-App-Anmeldung, HTTP/PHP/SQL und eigene Schreibrechte,
abgelehnte SQL-System-/Global-/Dateioperationen, fehlende fremde/private Pfade,
`.htaccess`-Rewrite und unbekannte Hosts. B als Host auf A wird abgelehnt;
A erreicht die geprüften B-Web-Adressen nicht, B antwortet weiterhin.
Diese Gegenproben sind keine vollständige Netzmatrix.

Alle fünf Quellhashes stimmen mit dem Rohbeleg überein. SHA-256 des Rohbelegs:
`efe572a84a0a762f64b01bdae102912184d46083ef5ea19ef84f88c23629ed19`.
`passed=true`, `cleanup_errors=[]`; keine Testcontainer oder Volumes bleiben.
Der private Vorher-/Nachher-Vergleich umfasst IDs, Images, Mounts, Laufzustände
und Startzeiten und ist unverändert. Scratch bleibt erhalten.
Sieben fokussierte Unit-Tests bestanden; eine frische unabhängige Prüfung
bestand mit denselben sieben Tests ohne wesentliche Findings.

Die vorhandenen unveränderlichen Private-Stable-Images wurden nur als Fixtures
verwendet. Es wurden keine frischen Release-Images, FTP, TLS/öffentlicher Eingang,
automatischer Start, Hostbudgets, Backup oder vollständige Netzmatrix abgenommen.
Der künftige Aufrufer muss Identitäten/Kollisionen, Layout und Engine erneut
prüfen und geschützte Secrets/Konfiguration vorbereiten. Die private Installation
wurde nicht aktualisiert; Produktaktivierung bleibt gesonderte Arbeit.

### Installierte inaktive Runtime-Vorbereitung (10.11.2026)

Der installierte Root-Befehl `hosting runtime-prepare` prüft Multi-Modus,
kanonischen WSL-Projektpfad, expliziten Betreiber-Engine-Pin und konfigurierte
unveränderliche Web-/PHP-/DB-/FTP-Image-IDs. Er beobachtet Host-/Betreiber-/Image-
Kollisionen, reserviert eine unveränderliche gepaarte Identität (Standardbereich
23000–59999), veröffentlicht geschützte Konfiguration/Secrets atomar und bereitet
Image, geprüftes Volume und Layout vor. Vor Eigentümervergabe werden Kollisionen
erneut geprüft. Nur der Layout-Hilfsaufruf erhält zusätzliche Rechte und sein
konkretes Kundenvolume. Es werden keine Siteordner oder Anwendungscontainer
angelegt; der Kunde bleibt gesperrt. Fehler behalten persistente Daten.

Der [unveränderte installierte Rohbeleg](verification-records.md#runtime-installed-2026-11-10)
enthält 18 bestandene Prüfungen: falsche Engine vor physischen Daten/Identität,
inaktive Vorbereitung, geschützte Bundle-/Secret-Metadaten, echtes Layout und
Marker, erhaltene Dateien/Secrets bei Wiederholung, verweigerte reservierte
UID-Kollision und Konfigurationsdrift sowie keine gestarteten Appcontainer.
`cleanup_errors` ist leer, die private Containeraufnahme unverändert. Alle zwölf
Quellhashes passen. SHA-256 des Rohbelegs:
`ad9b99822d4c45600b659ac0b195bfd43aa56dec018fc48c5e48eb86bcd99917`.

Die aktuelle WSL-Suite bestand mit 351 Tests und 31 Skips; die ergänzende
fokussierte Root-Prüfung bestand mit 103 Tests. Diese überlappenden Umfänge
werden nicht addiert. Eine frische unabhängige Prüfung bestätigte
alle zwölf Receipt-Quellhashes und nach Behebung des Restore-Findings keine
wesentlichen Findings innerhalb dieses Umfangs.

Die temporäre Restore-Sperre verweigert gewöhnliches Overlay bereits bei
physischen Kundenbäumen in Quelle oder Ziel, einschließlich Symlinks, vor
Produktdatei-/Lifecycle-Änderungen. Dediziertes Kunden-Recovery und konsistentes
Image-Backup/Restore sind nicht implementiert. Gewöhnliches privates Backup
bleibt unverändert; Private Stable wurde nicht aktualisiert. Startup, öffentliche
Endpunkte, FTP, Kundendienstaktivierung und Gesamtbudgets bleiben offen.

### Explizites Recovery nach Loop-Nummernwechsel (10.11.2026)

Der neue Root-Befehl `hosting runtime-recover` verlangt vorhandene Identität,
geschütztes Bundle/Secrets und Image. Er verwendet ausschließlich validierende
Layout-Prüfung mit fertigen Markern, ohne Reparatur oder neue Veröffentlichung.
Nur exakt eigene Labels, lokaler Driver/Scope und gleiche ext4-Mountoptionen
erlauben die Wiederzuordnung abgeleiteter Volume-Metadaten bei geänderter
Loop-Nummer. Jede Containerreferenz, auch gestoppt, blockiert dies; unmittelbar
vor Entfernen werden Metadaten und Referenzen erneut geprüft. Der Normalpfad
`runtime-prepare` verweigert einen solchen Unterschied weiterhin.

Der [unveränderte Rohbeleg](verification-records.md#runtime-recovery-2026-11-10) enthält
25 bestandene Prüfungen. Ein Guard-Testimage belegt genau die alte `/dev/loop2`;
der Kunde wird an `/dev/loop3` verifiziert. Normale Vorbereitung verweigert den
veralteten Volume-Verweis, explizites Recovery bindet nur den Kundenspeicher neu.
Guard-Hash, Kunden-Webmarker, Konfiguration und Secrets bleiben erhalten;
wiederholtes Recovery ist stabil. Eine gestoppte Containerreferenz wird ohne
Volume-Änderung verweigert. `cleanup_errors=[]`, private Containeraufnahme
unverändert; alle zwölf Quellhashes passen zum Beleg.

SHA-256 des unveränderten Rohbelegs:
`9e287116dfb68d1a18f113f616bdd5fe4123623af4448be2f3f7cc3b1edaf843`.

Die aktuelle WSL-Suite bestand mit 378 Tests und 40 Skips, ergänzend 56
fokussierte Root-Tests. Die überlappenden Umfänge werden nicht addiert.
Die unabhängige Prüfung bestand mit sieben Fake-Docker-Tests und bestätigte
anschließend alle zwölf Quellhashes und den Rohbeleg ohne wesentliche Findings.

Für diesen neuen Pfad fand kein tatsächlicher Docker-Desktop-/Kernelneustart
statt. Frühere manuelle Neustartbelege ersetzen seine Prüfung nicht. Automatischer
Boot, Recovery bei zurückbehaltenen Appcontainern und Kundenaktivierung sind
nicht abgenommen. Dies ist nur Volume-Metadaten-Recovery, kein image-konsistentes
Kunden-Backup/Restore; die bestehende gewöhnliche Restore-Sperre bleibt bestehen.

### Getrennte Unterverzeichnisse im Block-Volume (10.11.2026)

Der [erweiterte Rohbeleg](verification-records.md#storage-subpath-2026-11-10) enthält 17
bestandene Prüfungen. Ein über Compose gestarteter Prozess erhält per
`volume.subpath` ausschließlich `web` aus einem ext4-Volume, schreibt dort mit
UID 23001 und kann den getesteten Link `../db/marker` nicht lesen. Ein separater
Beobachter bestätigt den unveränderten DB-Marker und identische Geräte-IDs für
beide Unterverzeichnisse. Das ermöglicht getrennte Dienstansichten desselben
Kundendateisystems, ohne WSL-Mount-Weitergabe. Docker beschreibt diese Optionen
für [Compose](https://docs.docker.com/reference/compose-file/services/#volumes)
und [Volume-Unterverzeichnisse](https://docs.docker.com/engine/storage/volumes/#mount-a-volume-subdirectory).

Der erste Versuch scheiterte am Beobachter: root ohne `DAC_OVERRIDE` konnte das
dem Kunden gehörende Verzeichnis nicht lesen. Der Beobachter verwendet jetzt
die passende UID 23001; die Rechte des getesteten Web-Prozesses wurden nicht
erweitert. Beide Versuche hinterließen keine Cleanup-Fehler und veränderten die
private Containeraufnahme nicht. Eine unabhängige Sol-Prüfung bestätigte die
begrenzte Aussage. Dies ist kein vollständiger Nachweis gegen fremde Kunden
oder für die noch ausstehende Dienstinitialisierung und Quota-Betriebsführung.
