# Mehrkunden-Ausbau nach Private Stable 2.9.6

Stand 02.12.2026. **Webbetrieb, FTP-Kontoverwaltung und die administrative Kunden- und Domainverwaltung sind lokal erprobt. Die Freigabe für öffentliche Kunden steht aus.**
Ausgangspunkt ist `v2.9.6-private-stable` / `768b6fe76e01d0bbfbf2b983c022c4427776c492`.
Die verbindliche Bestandsarchitektur bleibt [ARCHITECTURE.md](../ARCHITECTURE.md).
Dieses Dokument konkretisiert ausschließlich ihre nächste Ausbaustufe.

## 1. Ziel und Umfang

MeowHome soll auf Docker Desktop/WSL zunächst einen kleinen, vom Betreiber
verwalteten Kundenbestand tragen. Ein Kunde darf mehrere eigene Websites,
Datenbanken und eingeschränkte FTP-Zugänge verwalten. Fremder PHP-Code und
manipulierte Kundenanfragen gelten als nicht vertrauenswürdig.

Der erste vollständige Kundenumfang umfasst:

- Betreiber legt Kunden, Limits und bestätigte Domains an; keine offene Registrierung.
- Kunde meldet sich an, verwaltet eigene Dateien und FTP-Zugänge und erhält nur
  die Zugangsdaten seiner Datenbanken. Keine fremden Inventare oder Rohkonfigurationen.
- Websites liefern PHP und statische Dateien aus; FTPS unterstützt Upload,
  Download, Verzeichnisse und Passwortwechsel innerhalb des Kundenbestands.
- Betreiber kann einen Kunden sperren, wieder freigeben und separat sichern oder
  wiederherstellen. Sperren löscht keine Daten.
- Bestehende private Websites bleiben im bisherigen Betreiberbereich.

Abrechnung, Reseller, Mailhosting, beliebige Docker-Images, SSH/Shellzugänge,
Kundenzugriff auf Apache-Rohkonfiguration und ein allgemeiner DNS-Editor gehören
nicht in diesen ersten Umfang. Das sind spätere, eigenständige Anforderungen.

Die Annahmen „mehrere Websites pro Kunde“ und „Betreiber übernimmt Onboarding und
Account-Recovery“ sind Vorschläge für das MVP, keine bereits vorhandenen Funktionen.

## 2. Warum eine Rechte-Erweiterung allein nicht reicht

| Aktueller Pfad | Nachgewiesener Stand in 2.9.6 | Konsequenz für Kunden |
|---|---|---|
| [Compose](../assets/root/docker-compose.yml), `php` / `ftp` | gemeinsamer `PUID:PGID`, vollständiges `htdocs` eingebunden | Keine gemeinsame PHP-Ausführung für fremde Kunden |
| [Apache-Image](../assets/web/Dockerfile) | `FollowSymLinks`, `AllowOverride All`, gemeinsame Webroots | Auch die statische Auslieferung muss kundenspezifische Mounts haben |
| [FTP](../assets/tools/ftp/meowftp.py), `db` / `_local_root_for` / `apply` | SQLite besitzt Logins und Domain-Zuordnungen, Domain-Views sind erzeugt | FTP-Login ist keine Kundenidentität und keine PHP-Sandbox |
| [UI](../meowhome-ui/app/main.py), `require_auth` / `control_request` | ein Administrator, administrativer Control-Token | Kundenportal erhält weder diesen Token noch diese Routen |
| [Control](../meowhome-control/server.py), `authorized_role` / `mariadb_sql` / `do_POST` | feste administrative Operationen, projektweiter Zugriff, Docker-Socket | Kundenzugriffe benötigen eine zusätzliche serverseitige Berechtigungsprüfung |
| [Backup](../assets/tools/backup/backup.sh), [Restore](../assets/tools/backup/restore.sh) | projektweite Sicherung, globale Datenbank, feste Containernamen | Kundensicherung muss abgegrenzt und abwärtskompatibel ergänzt werden |

Die vorhandenen sicheren Pfadoperationen, CSRF-Prüfungen, FTP-Validierungen,
VHost-Transaktionen und Backup-Prüfungen werden weiterverwendet. Ihre bisherigen
Annahmen über einen einzigen Betreiber werden nicht als Kundenautorisierung ausgelegt.

## 3. Vorgeschlagene Verantwortung und Datenhaltung

| Verantwortung | Besitzer im Zielentwurf | Abgrenzung |
|---|---|---|
| globale Einstellungen, Docker-Ziel | `.env` und operativer Core | keine vom Kunden überschreibbaren Hostpfade oder Socket-Adressen |
| Kunden, Portalidentitäten, Ressourcenzuordnung, Limits, gewünschter Zustand | neues Hosting-Modul im Core, persistiert in `state/hosting.sqlite` | bestehende FTP-Datenbank wird nicht zum Kundenregister umgedeutet |
| FTP-Zugangsdaten und aktive Konto-Einstellungen | weiterhin `ftp/users.sqlite` | Hosting-Register referenziert Konten; keine zweite Passwortkopie |
| private/manuelle VHosts | weiterhin `apache/vhosts/*.conf` | keine automatische Übernahme in die Kundenverwaltung |
| neue verwaltete Kunden-Websites | Site-Definition des Hosting-Moduls | zugehörige Apache-Konfiguration wird ausschließlich daraus erzeugt |
| Dienstzustand | weiterhin Compose | Hosting-Modul erzeugt deklarative Services, keine zweite Containerverwaltung |
| Zertifikate und DNS-Automatik | vorhandene Certbot-/DNS-Adapter | Freigabe einer Domain kommt vor Ausstellung oder Routingänderung |
| globale Hostnamen-Reservierung | eine Core-Funktion über private VHosts und verwaltete Site-Definitionen | kein unabhängiger Kunden-/Admin-Konfliktcheck |
| Sicherung und Restore | vorhandener Backup-/Restore-Owner | kundenspezifische Erweiterung, kein zweites Backup-System |

`state/hosting.sqlite` übernimmt diese bisher fehlende Verantwortung; die in
Abschnitt 8 beschriebene B1-Grundlage setzt erst einen Teil des folgenden
Zielmodells um:

- `customer`: unveränderliche ID, Anzeigename, gewünschter Status, Limitprofil,
  Schema-/Datensatzrevision; kein vom Namen abgeleiteter Unix- oder Pfadbesitz.
- `principal`: Login, Passwort-Hash, Betreiber-/Kundenrolle, zugeordnete Kunden-ID,
  Sperrstatus und Session-Version. Passwort-Hash mit geeigneter KDF und individuellem Salt.
- `site`: ID, Kunden-ID, bestätigte Hostnamen, Laufzeitprofil, revisionsgeprüfte Einstellungen.
- `resource_binding`: Kunden-ID, Art und bestehende Ressourcen-ID für FTP-Konten,
  Datenbanken und Sicherungen. Keine doppelte Ablage ihrer Nutzdaten oder Passwörter.
- `operation`: ID/Idempotenzschlüssel, gewünschte Revision, Arbeitsschritt,
  Ergebnis und Fehlerklasse für wiederaufnehmbare Bereitstellung.

Kunden-ID ist Pflicht für Kundenressourcen. Unbekannte Zuordnung führt zur
Ablehnung; fehlende Zuordnung bedeutet niemals „gehört dem aktuellen Kunden“.
Private Altdaten bleiben ausdrücklich Betreiberressourcen.

Zwei SQLite-Dateien erhalten keine vorgetäuschte gemeinsame ACID-Transaktion:
Änderungen über Hosting- und FTP-Owner werden zunächst als ausstehend geführt,
idempotent angewendet und erst nach Prüfung freigegeben. Teilfehler dürfen keine
zusätzlichen Zugriffsrechte hinterlassen. Wiederholungen behalten dieselbe Operations-ID.

Kundendefinitionen sind eine bewusste neue Verwaltungsart. Änderungen an erzeugten
VHosts/Compose-Dateien werden als Drift erkannt; die Advanced-UI darf sie nicht
parallel bearbeiten. Manuelle Konfiguration bleibt im privaten Betreiberbereich.

### Globale Domain- und Aliasbelegung

Ein gemeinsamer Core-Pfad reserviert Hostnamen **vor** Zertifikatausstellung oder
Routingaktivierung. Er berücksichtigt private VHosts, deren Aliase/Wildcards und
alle bereits reservierten Kundendefinitionen, auch während `pending`, `provisioning`
oder einer Sperre. Die vorhandene VHost-/Alias-Auswertung wird hierfür
wiederverwendet; sie erhält keine zweite, abweichende Kundenimplementierung.

- Namen werden einheitlich normalisiert (IDNA, Kleinschreibung, abschließender
  Punkt). Exakte Duplikate und überlappende Apache-Aliase/Wildcards sind Konflikte,
  auch zwischen einem Kunden und einer privaten Website. Zertifikat-SANs sind
  davon getrennt nach ihrer TLS-Semantik zu prüfen.
- Reservierung und Revision werden unter einer gemeinsamen Transaktion und
  Änderungssperre geprüft/geschrieben. Die Sperre umfasst alle von MeowHome
  ausgelösten VHost-Schreib-, Aktivierungs- und Reload-Pfade, einschließlich der
  privaten Advanced-UI. Gleichzeitige Anfragen dürfen denselben Namen nicht gewinnen.
- Private Dateien bleiben deren Quelle. Ihre normalisierte Belegung und Revision
  werden unter der Sperre eingelesen und vor Aktivierung erneut geprüft. Externe
  manuelle Dateiedits werden als Drift erkannt; bei Konflikt wird Aktivierung/
  kontrollierter Reload verweigert. Direkte Root-Eingriffe außerhalb MeowHomes
  sind keine untrusted Kundenschnittstelle und umgehen bewusst diesen Vertrag.
- Sperren oder vorübergehender Ausfall geben keine Domain frei. Restore,
  Wiederfreigabe und Migration prüfen die aktuelle globale Belegung erneut.
  Freigabe/Übertragung einer Reservierung bleibt eine ausdrückliche Betreiberaktion.

Der Kunden-MVP vergibt bestätigte konkrete Hostnamen. Wildcard-Delegation und
Ausnahmen für bestehende private Catch-all-VHosts erfolgen nicht automatisch.

## 4. Isolation und Rechte

### 4.1 Laufzeit pro Kunde

Empfohlener erster Aufbau: getrennte Web-, PHP- und FTPS-Dienste pro Kunde;
eine eigene MariaDB-Instanz wird bei Bedarf zugeschaltet. Das benötigt mehr
Ressourcen als ein gemeinsamer Pool, vereinfacht aber Mount-, Datenbank-, Restore-
und Ausfallgrenzen. Die Kapazität wird vor Aufnahme von Kunden gemessen.

```mermaid
flowchart LR
    Visitor[Website-Besucher] --> Edge[Gemeinsamer TLS-Eingang]
    Edge --> WebA[Kunde A: Web]
    Edge --> WebB[Kunde B: Web]
    WebA --> PhpA[Kunde A: PHP]
    WebB --> PhpB[Kunde B: PHP]
    PhpA --> DbA[Kunde A: Datenbank]
    PhpB --> DbB[Kunde B: Datenbank]
    FtpA[Kunde A: FTPS] --> FilesA[Dateien A]
    PhpA --> FilesA
    WebA --> FilesA
    FtpB[Kunde B: FTPS] --> FilesB[Dateien B]
    PhpB --> FilesB
    WebB --> FilesB
    Customer[Kundenbrowser] --> Portal[Kundenportal ohne Admin-Token]
    Portal --> Policy[Control: Session und Ressourcenberechtigung]
    Admin[Lokale Betreiber-UI] --> Policy
    Policy --> Core[Hosting-Core und bestehende Adapter]
```

Das Diagramm zeigt erlaubte fachliche Verbindungen, keine pauschalen gemeinsamen
Docker-Netze. Die tatsächliche Netzmatrix wird separat geprüft.

- Kundendienste erhalten ausschließlich ihre eigenen Datenpfade. Kein Mount des
  gesamten Projekts, aller Webroots, globaler `.env`, Host-Laufwerke, Docker-Sockets
  oder anderer Kunden. Dateien bleiben WSL-/Linux-Bind-Mounts.
- Der gemeinsame TLS-Eingang erhält keine Kunden-Webroots. Er leitet auf die
  jeweiligen Webdienste weiter; statische Dateien und `.htaccess` verbleiben dort.
- Kundenskripte laufen unter eigener UID/GID, ohne Root, zusätzliche Capabilities,
  Host-PID-/Host-Netzmodus oder privilegierten Container. Root-Dateisystem möglichst
  schreibgeschützt; notwendige temporäre Pfade sind ausdrücklich begrenzt.
- Plattformweite Secrets werden nicht mit `env_file: .env` an Kundendienste verteilt.
  PHP erhält nur die benötigten eigenen Anwendungszugänge.
- Kunden-Websites dürfen keine beliebigen Container-Images, Entrypoints, Mounts,
  Proxy-Ziele oder Compose-Fragmente anfordern.

Docker-Isolation hängt von Namespace-, Kernel-, Daemon- und Konfigurationsgrenzen
ab. Der Entwurf behauptet keine Garantie gegen Kernel-/Hypervisor-Lücken.
Docker-Socket-Zugriff bleibt ausschließlich beim vertrauenswürdigen Control-Dienst.
Siehe [Docker Engine Security](https://docs.docker.com/engine/security/).

### 4.2 Dateibesitz und FTP

Der Core vergibt und persistiert kollisionsfreie Kunden-UIDs/GIDs. PHP und FTP
eines Kunden verwenden dieselbe Identität; andere Kunden erhalten andere IDs.
Neu angelegte Datenverzeichnisse erhalten nur die notwendigen Betreiber- und
Dienstrechte. Kein `777` und kein rekursives Chown beim Containerstart.

Benötigter Betreiberzugriff wird ausdrücklich über Gruppen/ACLs und den
privilegierten, autorisierten Dateiadapter umgesetzt. Die konkrete ACL-Vererbung
muss für PHP-, UI- und FTP-erzeugte Dateien, Umask und neu angelegte Unterordner
gemeinsam geprüft werden. Ein globaler Rechte-Reparaturlauf darf Kundenbäume nicht
wieder auf die private gemeinsame UID umstellen.

FTP-Konten bleiben SQLite-verwaltet. Für jeden FTPS-Dienst wird nur sein eigener
Auth-Zustand erzeugt. Ein Konto darf nur Domains desselben Kunden erhalten;
`allow-all` bleibt ausschließlich eine private Betreiberfunktion.

**Bewusster MVP-Kompromiss:** getrennte FTPS-Dienste benötigen eigene Steuerports
und passive Portbereiche. Die Zuordnung muss kollisionsfrei, persistent und im
Portal sichtbar sein. Ein gemeinsamer Port 21 für alle Kunden wäre ein anderer
Gateway-/FTP-Entwurf und wird nicht nebenbei durch einen ungeprüften Proxy ergänzt.
Bestands-FTP behält seine bisherigen Ports. FTPS-Zertifikate sind pro Endpunkt
zugeordnet; Ausstellen und Erneuern bleiben Aufgaben des Zertifikat-Owners.

### 4.3 Netz und Datenbanken

| Ursprung | Zulässiges Ziel | Verbotene Ziele |
|---|---|---|
| öffentlicher Besucher | TLS-Eingang, explizit veröffentlichter FTPS-Endpunkt | PHP-FPM, Datenbank, Control direkt |
| TLS-Eingang | ausgewählte Kunden-Webdienste und Portal | Kunden-Datenbanken/PHP direkt |
| Kunden-Webdienst | eigenes PHP | Control, Betreiber-UI, fremde Backends |
| Kunden-PHP | eigene Datenbank; optional gesondert freigegebener ausgehender Zugriff | andere Kunden, Host/LAN, Docker API, Steuerdienste |
| Kunden-FTPS | nur eigene Auth-Dateien, Daten und Zertifikate | Datenbanken, Control, fremde Dateibäume |
| Portal | eng begrenzte Control-Routen mit authentifiziertem Kundenkontext | Docker-Socket und administrativer Control-Token |

Ein getrenntes Bridge-Netz allein beweist diese Matrix nicht: Teilnehmer desselben
Netzes können grundsätzlich miteinander kommunizieren, veröffentlichte Hostports
sind gesonderte Wege. Deshalb gehören `host.docker.internal`, Gateway-Adressen,
Windows/WSL-Host, IPv6 und veröffentlichte Betreiberports in die Tests.
Siehe [Docker Bridge Networking](https://docs.docker.com/engine/network/drivers/bridge/).

Der B0-Kandidat verwendet deshalb Unix-Sockets für Web → PHP → MariaDB.
PHP und MariaDB haben `network_mode: none`; jeder Socket-Pfad gehört nur seinem
Kunden. Der Kunden-Webdienst besitzt ausschließlich den eigenen FPM-Socket,
PHP zusätzlich den eigenen SQL-Socket. Ein nur lesbar eingebundenes
Socket-Verzeichnis verhindert die Verbindung nicht. Zugangsdaten und SQL-Grants
bleiben zusätzlich notwendig.

Der gemeinsame Eingang hängt an getrennten internen Web-Netzen, lauscht aber
ausschließlich auf seiner äußeren Netzschnittstelle. FTPS erhält im Versuch
einen festen TCP-Relay pro Kunde für Steuer- und Passivport. Auch dessen Listener
ist nur außen gebunden. Diese Relays sind **Testcode**, kein installierter Gateway
oder freigegebener öffentlicher FTP-Endpunkt. Portvergabe, Zertifikatsprüfung,
Parallelität und dauerhaft überwachter Betrieb müssen im Produkt-Adapter gelöst
werden. Die Netzmatrix wird nicht durch pauschale Bridge-Mitgliedschaften ersetzt.

Ausgehender Internetzugriff startet im Isolationsprototyp gesperrt. Vor Freigabe
von Updates, APIs oder SMTP braucht er einen nachweisbar begrenzten Egress-Pfad,
der Host/LAN/Steuerdienste auch bei DNS-Wechseln und Redirects sperrt. Ohne diesen
Nachweis bleibt der entsprechende Funktionsumfang eingeschränkt.

Kunden erhalten Datenbank-Anwendungsbenutzer mit expliziten eigenen Schemas,
ohne globale Grants, `FILE`, Benutzerverwaltung oder Plattform-Root-Passwort.
Die private globale phpMyAdmin-Instanz bleibt Betreiberwerkzeug. Ein späterer
Kunden-DB-Editor darf weder deren Auto-Login noch Root-Zugang übernehmen.

### 4.4 Portal und Autorisierung

Betreiberentscheidung vom 09.11.2026: Singlemodus ist der Standard. Erst nach der
Einrichtung kann der Serverbesitzer im administrativen Dashboard Mehrkundenbetrieb
wählen und den VHost für das Portal festlegen. Der Betreiber kann eine eigene Subdomain als Portal-VHost auswählen.
Bestehende private Websites werden dabei nicht automatisch Kunden zugeordnet.
Die Umschaltung muss die tatsächlich verfügbare isolierte Laufzeit prüfen; ein
Konfigurationswert allein gibt keinen Kundenbetrieb frei. Im Dashboard bestätigt
der Betreiber die angezeigte Docker-Desktop-Engine. Control prüft sie erneut und
speichert Modus und Engine-ID unter einer Dateisperre in der bestehenden `.env`.
Die entsprechenden lokalen Befehle sind `hosting mode --json` und
`hosting enable-multi --engine-id ENGINE_ID --json`. Kundenregister,
Dienststart und Veröffentlichung sind eigene Schritte.

Unter **Kunden und Domains verwalten** legt der Betreiber gesperrte Kunden an.
Das erste Anlegen initialisiert das Register. Nach Aktivierung der
Domainreservierungen lassen sich Websites und Aliase zuweisen. Namen werden
gegen private VHosts und sämtliche Kundenreservierungen geprüft. Änderungen
verwenden die Revision der angezeigten Website. Sobald ein Kundenregister
existiert, verweigert die private Sicherung den Export. Die Kundenwiederherstellung
und das öffentliche Portal stehen noch aus.

Für das künftige Kundenportal speichert das Dashboard einen eindeutig zugeordneten,
von MeowHome erzeugten VHost als `MEOWHOME_PORTAL_VHOST` in `.env`.
Die Veröffentlichung des Portals und die Anbindung an diesen VHost stehen aus.

Das Kundenportal wird als eigener Prozess mit eigenen Routen, Cookies und
minimalen Mounts betrieben. Es kann Rendering-/Formbausteine teilen, lädt aber
nicht die administrativen Routen der bisherigen `app.main`.

Control prüft für **jede** Kundenabfrage und Mutation die Session, den aktiven
Kundenstatus, die Aktion und den Ressourcenbesitz. Ein Formularfeld `customer_id`,
ein Hostname oder ein Ressourcenname ist kein Berechtigungsnachweis.
Der Portal-Dienst erhält höchstens ein begrenztes Gateway-Credential für den
Loginpfad; Benutzeraktionen benötigen zusätzlich den validierten Kundenkontext.
Der Betreiber-Token und Certbots Reload-Token behalten ihre getrennten Rollen.

Zieloperationen heißen beispielsweise `customer.create`, `site.create`,
`file.write`, `ftp.assign`, `database.create`, `customer.suspend` und
`backup.customer.restore`. CLI und HTTP benutzen dieselbe Core-Policy und denselben
Änderungspfad. Es gibt keine Kundenoperation für Shell/Exec, beliebiges SQL,
beliebige Container oder rohe Compose-/VHost-Dateien.

Sessions sind widerrufbar; Sperre, Logout, Passwort-Reset und Passwortwechsel
beenden die betroffenen Sessions. Loginversuche werden begrenzt. Das erste Login
nutzt einen kurzlebigen Einmalzugang, der Betreiber-Reset macht alte Sessions
ungültig. Mutationen behalten CSRF- und Origin-Prüfung; öffentliche Portalsitzungen
erfordern TLS und sichere Cookies. Audit speichert nur Akteur, Aktion, Ziel und
Ergebnis. Die Policy folgt dem Prinzip „standardmäßig verweigern, jeden Zugriff
prüfen“: [OWASP Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).

## 5. Limits und zwingender WSL-Vorversuch

CPU-, RAM- und PID-Grenzen werden pro Kundendienst gesetzt und zusammen pro Kunde
budgetiert. Reserven für Betreiber, Host und Datenbanken bleiben frei; neue Kunden
werden bei fehlender Kapazität nicht angelegt. Logrotation, Upload-Limits,
Verbindungsgrenzen und begrenzte Backup-Parallelität gehören zum selben Budget.
Konkrete Tarifwerte entstehen erst aus Messungen, nicht aus ungetesteten Defaults.
Docker setzt solche CPU-/RAM-Grenzen nicht automatisch:
[Resource Constraints](https://docs.docker.com/engine/containers/resource_constraints/).

**Offene technische Zulassungsbedingung: harte Speicherplatzgrenzen.** Eine UI-Anzeige
oder periodisches `du` verhindert kein Vollschreiben durch PHP/FTP/SQL. Container-
Speicheroptionen dürfen nicht als Quota für eingebundene Hostverzeichnisse
ausgegeben werden. Zu prüfen sind ein geeignetes quota-fähiges Host-Dateisystem
oder separat begrenzte, im WSL-Dateisystem eingehängte Kunden-Datenbereiche.
Dateien, Datenbankdateien, temporäre Daten, Logs und Backups brauchen dabei jeweils
eine Grenze; auch Inodes und tatsächlich reservierter Gesamtspeicher zählen.
Die bestehenden privaten Daten bleiben direkt bind-gemountet. Keine automatische
Umformatierung, Mount-Änderung oder Einführung benannter Docker-Volumes im
bestehenden Betrieb. Für neue Kundenspeicher wird seit 09.11.2026 zusätzlich der
separate Block-Volume-Adapter aus dem B0-Bericht geprüft; seine begrenzten
Backingfiles bleiben im WSL-Dateisystem. Das ist keine Migration privater Daten.
Zum Mount-Modell: [Docker Bind Mounts](https://docs.docker.com/engine/storage/bind-mounts/).

Vor erster Kundenimplementierung wird in einem wegwerfbaren Aufbau geprüft:

1. Gewählter Docker-Engine-Endpunkt ist eindeutig; falsche Engine führt zum Abbruch.
2. UID/GID, ACLs, symlink-sichere Pfadoperationen und Quota funktionieren tatsächlich
   auf den eingesetzten WSL-Bind-Mounts, auch nach Windows-/WSL-Neustart.
3. Die Netzmatrix lässt sich einschließlich Hostzugriff und Egress durchsetzen.
4. CPU/RAM/PID- und Speicherplatz-Erschöpfung bei A beeinträchtigt B und den
   Betreiber nicht außerhalb des vereinbarten, messbaren Betriebsbudgets.

Docker dokumentiert mögliche Konflikte beim parallelen Betrieb von Docker Desktop
und nativem Docker in derselben WSL sowie Grenzen des gemeinsamen WSL-Kernels.
Die bestehende andere Docker-Installation wird nicht automatisch entfernt.
Wenn die erforderlichen Grenzen hier nicht nachweisbar sind, bleibt Docker
Desktop/WSL Testziel; eine stärkere Laufzeit-/Hostgrenze wird vor Fremdkundenbetrieb
zurück an die Architekturentscheidung gegeben.
[Docker Desktop WSL](https://docs.docker.com/desktop/features/wsl/).

## 6. Bereitstellung, Sperre und Wiederanlauf

Ein Kundenauftrag durchläuft `pending → provisioning → active` oder `error`.
Erst geprüfte Datenpfade, Dienste, FTP-Zustände, DB-Grants und Routing geben den
Kunden frei. Wiederholen eines Auftrags erzeugt keine zweite Identität, UID oder
Portzuweisung. Abbruch hinterlässt einen nachvollziehbaren, gesperrten Zustand.

`suspend` widerruft Sessions, FTP-Zugang und Routing und stoppt Kundenausführung,
behält aber Daten und Sicherungen. Beim Wiederfreigeben werden individuell
deaktivierte FTP-Konten nicht pauschal eingeschaltet. `retire` ist zunächst eine
Sperre mit Aufbewahrung; endgültige Löschung ist eine separate Betreiberaktion
nach einer referenzierbaren Sicherung.

Compose bleibt Lifecycle-Owner. Vorgesehen ist eine vom Core erzeugte Datei für
Kundendienste, eingebunden über Compose `include`. Das bestehende FTP-Override
und kundeneigene Overrides werden nicht überschrieben. Namensräume, Pfade und
Netze werden deterministisch aus internen IDs erzeugt. Die Versionsanforderung
an Host-CLI und Control-Image steigt dabei auf mindestens Compose 2.20.3;
Preflight prüft beide. [Compose include](https://docs.docker.com/compose/how-tos/multiple-compose-files/include/).

Alle Runtime-Mutationen prüfen zusätzlich die freigegebene Engine-Identität.
Ein Wechsel auf den anderen Docker-Dienst darf nicht versehentlich dieselben
Datenbankverzeichnisse ein zweites Mal öffnen.

## 7. Migration und Recovery

Der private Stable-Tag, sein ZIP, die Images und die gesicherte Installation bleiben
unverändert. Entwicklung und Tests verwenden einen eigenen Branch und isolierte
Testdaten. Vor Produktcodeänderungen erhält der Entwicklungsstand eine eigene
Vorabversion; `2.9.6` wird nicht für neue Funktionen wiederverwendet.

1. Neues Register zunächst leer; keine Ableitung von Kunden aus vorhandenen FTP-
   Logins, Domainnamen oder Dateibesitzern. Private Ressourcen bleiben privat.
2. Zuerst zwei neue Testkunden mit synthetischen Daten. Bestands-Websites und
   deren gewollte gemeinsame Rechte werden nicht automatisch umgestellt.
3. Optionale spätere Übernahme einer Website: Vorschau von Pfaden, Eigentümern,
   Verweisen, Datenbankrechten und FTP-Zugängen; Sicherung; begrenzte Schreibpause;
   Kopie/Übernahme; gezielte Eigentümeranpassung auf dem Host; Prüfung; Routingwechsel.
4. Rückweg beschreibt Daten und Schema ebenso wie Code/Images. Ein bloßer Checkout
   von 2.9.6 darf keine neueren Kunden- oder Backup-Schemata öffnen und verändern.

Der vorhandene Backup-Owner erhält einen expliziten Kunden-Scope und ein
versioniertes Manifest. Eine Kundensicherung enthält ausschließlich eigene
Dateien, Definitionen, benötigte FTP-Identitäten und logische Datenbank-Dumps.
Plattform-`.env`, Control-Tokens, fremde Zertifikatschlüssel und andere Kunden
gehören nicht in einen Kundendownload. Nach außen exportierte Backups sind von
privilegierten internen Disaster-Recovery-Backups zu unterscheiden.

Kunden-Restore prüft Manifest und Scope vor jedem Stopp oder Schreibzugriff,
erkennt Pfad-/Link-Konflikte und wird zuerst in ein isoliertes Ziel wiederhergestellt.
Er stoppt niemals den gesamten Stack. Identitäts- oder Ressourcen-ID-Konflikte
werden nicht durch stilles Überschreiben gelöst. Wiederherstellen eines alten
Backups darf widerrufene Portal-Sessions oder Betreiberrechte nicht reaktivieren.
Der globale Restore bleibt eine explizite Betreiberfunktion und liest weiterhin
die bisherigen privaten Backupformate.

## 8. Umsetzung in überprüfbaren Schritten

| Schritt | Konkretes Ergebnis | Voraussetzung für den nächsten Schritt |
|---|---|---|
| B0: Plattformnachweis | zwei wegwerfbare Laufzeitbereiche mit Netz-, Datei- und Quota-Tests | harte Grenzen auf Docker Desktop/WSL nachgewiesen oder Zielmodell revidiert |
| B1: Ownership/Policy | Hosting-Register, ID-Zuordnung, Schema-Migration, widerrufbare Principals | negative Zugriffstests für jeden Ressourcentyp, private Regressionen unverändert |
| B2: Provisionierung | getrennte Web/PHP/DB-Dienste, Ressourcenlimits, generierte Compose-/VHost-Dateien | A/B-Isolation und Wiederanlauf nach jedem unterbrochenen Schritt |
| B3: FTP/Rechte | kontenspezifische Generatoren, Endpunkte, UID/GID/ACL-Vererbung | echte FTPS-Sitzungen und Schreibzugriff über PHP/UI/FTP; fremde Zugriffe scheitern |
| B4: Portal | Kundenlogin, eigene Ressourcen, zentrale Policy, keine Admin-Routen | vollständige HTTP-Autorisierungs-, CSRF-, Sperr- und Sessiontests |
| B5: Recovery/Betrieb | Kundenexport/-restore, Migration, Kapazitätsdiagnose, Update/Rollback | Restore von A verändert B nicht; Neustart-/Last-/Fehlertests; frische unabhängige Prüfung |

Die Reihenfolge verhindert, dass zuerst eine Kunden-UI gebaut und ihre fehlende
Laufzeitisolation später nachgerüstet wird. Nach den isolierten B0-Nachweisen kann
die unabhängige B1-Grundlage ohne Laufzeitaktivierung entstehen. Offene B0-
Betriebsnachweise bleiben Voraussetzungen für Bereitstellung und Kundenfreigabe.

Fortschritt vom 01.11.2026: Der [isolierte B0-Plattformversuch](B0-PLATFORM.md)
belegt begrenzte Dateisysteme, PHP-/FTP-Rechte sowie ausgewählte Netz- und
Ressourcengrenzen auf dem aktuellen WSL-System. Auch ein echter Docker-Desktop-/
WSL-Neustart mit erneutem Daten-, ACL- und Speichergrenzentest wurde bestanden.
Ergänzend sind echte Datenbank-, Backup-/Restore- und Log-Füllversuche dokumentiert.
MariaDB 10.11.16 beendet sich beim Platzmangel; Daten und bestätigte Zeilenanzahl
konnten im isolierten Recovery erhalten werden. Dieser Fehlerpfad bleibt vor
Kundenfreigabe betrieblich zu lösen. Der daraus entstandene atomare Backup-Fix
liegt ausschließlich in 2.9.7-dev.1; die private Installation bleibt 2.9.6.
B0 bleibt bis zu den dort benannten automatischen Start-, Netzwerk-, Speicher-
und Betriebsnachweisen offen.

Fortschritt vom 02.11.2026: Eine testweise systemd-/Compose-Kette prüft das Mount
vor Anwendungsstart, verweigert fehlende/falsche Dateisysteme und stellt einen
abgestürzten Testdienst mit seinen Daten wieder her. Ein neuer Bind-Übergabepfad
pro Aktivierung umgeht eine nachgewiesene veraltete Desktop-Sicht; ein Start-Guard
im Container verweigert zusätzlich unbeschränkte Dateisysteme. Details und Grenzen
stehen im [B0-Bericht](B0-PLATFORM.md). Das ist noch kein dauerhafter Host-Adapter
oder Nachweis eines automatischen Windows-Kaltstarts.

Ebenfalls am 02.11.2026 wurde der vollständige Testpfad HTTP → Apache → FPM → SQL
mit zwei Kunden sowie FTPS vom Windows-Host und einem normalen Docker-Client
ausgeführt. Eigene Schemaoperationen und FTP/PHP-Dateizugriff funktionieren;
fremde Logins, globale SQL-Rechte und die geprüften ausgehenden TCP-Verbindungen
werden verweigert. Die Rohdaten und ausdrücklichen Grenzen stehen im
[B0-Bericht](B0-PLATFORM.md). Kundenregister, Provisionierung und Portal entstehen
dadurch noch nicht; B0 bleibt wegen der übrigen Betriebsnachweise offen.

Fortschritt vom 03.11.2026: Der FTP-Test nutzt ein schreibgeschütztes Root-
Dateisystem und eigene begrenzte System-Schreibbereiche. Sieben tatsächliche
Füllversuche, parallele B-Transfers und ein gezielter A-Neustart einschließlich
Daten-/Login-Erhalt sind im [B0-Bericht](B0-PLATFORM.md) belegt. Der bestehende
FTP-Entrypoint bleibt der Konfigurations- und UID-Mapping-Pfad. Dies ist noch
keine Installation oder dauerhafte Pflege dieses Layouts durch den Host-Adapter.

### B1-Grundlage vom 07.11.2026

Die folgenden datierten Abschnitte halten die jeweiligen Entwicklungsstände fest.
Der aktuelle Stand ist die nachfolgende Identitätserweiterung mit Schema 5 vom 10.11.

Dieser erste Stand ist in Commit `3ca8767` gesichert; die nachfolgende
Authentifizierungserweiterung verwendet Schema 2.

Der neue Core [hosting.py](../assets/tools/hosting.py) implementiert ein explizit
initialisiertes `state/hosting.sqlite` mit Schema-Version 1. Der Installer liefert
das Modul aus und lässt vorhandene Register unangetastet; er legt keine Kunden,
Sessions oder Datenbank automatisch an. Erst der lokale Betreiberbefehl `init`
veröffentlicht das vollständig angelegte Register atomar mit Modus 0600.
Fremde/neue Schema-Versionen, Datenbank-Symlinks und unsichere Dateimodi werden
abgelehnt. Das direkte Elternverzeichnis darf weder für die Gruppe noch für
andere Benutzer beschreibbar sein; der gesamte Pfad gehört in einen geschützten
Betreiberbereich. Bestehende Verzeichnisrechte werden nicht repariert oder geändert.

Implementiert sind Kunden mit unveränderlichen IDs, zugeordnete Principals,
neue logische Ressourcen der Arten Site/FTP/Datenbank/Backup/Log und widerrufbare
Sessions. Neue Kunden sind gesperrt. Reservierte Ressourcen sind noch keine
vorhandenen Dienste oder Datenpfade; private Ressourcen werden niemals automatisch
übernommen. Die in Abschnitt 3 beschriebenen Backend-Bindings, Site-Definitionen,
Limits und Provisionierungsoperationen fehlen noch.
Die Ressourcenreservierungen sind über diese API unveränderlich und haben
Revision 1. Ressourcenstatus, Umbindungen und zugehörige Revisionsbedingungen
werden erst zusammen mit den entsprechenden Mutationsoperationen eingeführt.

Zentraler Zugriff erfolgt mit einem opaken Session-Token und einer konkreten
Aktion/Ressourcen-ID. Der Core prüft Ablaufzeit, Principal-/Kundensperre,
Widerrufsgeneration, Ressourcenbesitz und eine feste Aktionsliste. Unbekannte,
fremde oder nicht erlaubte Zugriffe ergeben dieselbe Ablehnung ohne Metadaten.
Ein Sperren und späteres Freigeben reaktiviert keine alten Sessions. Tokens werden
nur gehasht gespeichert; ein vertrauenswürdiger Issuer erhält den Wert einmalig.
Eine laufende autorisierte Operation hält die Transaktion bis zu ihrem Ende;
parallele Sperren können die Prüfung nicht zwischen Freigabe und Aktion überholen.
Externe Nebenwirkungen erhalten dadurch keine gemeinsame ACID-Transaktion.

Die lokalen Betreiberbefehle sind bewusst auf Registerpflege begrenzt:

```bash
./tools/meowhome.py hosting init --json
./tools/meowhome.py hosting create "Vorbereiteter Kunde" --json
./tools/meowhome.py hosting list --json
./tools/meowhome.py hosting suspend CUSTOMER_ID --revision REVISION --json
```

`create` legt nur einen gesperrten Eintrag an. Ursprünglich sperrte `suspend` nur
Registerzugriffe. Der unten beschriebene Schema-7-Pfad ergänzt für verwaltete
Kunden den geprüften Dienststopp; unverwaltete Einträge behalten die reine
Registersperre. Der unten beschriebene Webstart ist der installierte
Aktivierungspfad für vorbereitete Kunden ohne FTP. Principal-Anlage und
Session-Ausgabe bleiben internen Adaptern vorbehalten. Die internen
Managementmethoden dürfen nur vertrauenswürdige Betreiber-/Login-Adapter aufrufen.
Passwortprüfung, Loginbegrenzung, sichere Cookies, Browser-CSRF und widerrufssichere
Backup-/Restore-Integration werden vor öffentlichen Kundenrouten benötigt.
Ein Permit schützt nur seine eine Ressource; spätere Adapter müssen zusätzliche
Ziel-IDs und Dateipfade innerhalb derselben Autorisierungsgrenze prüfen.

Die private Installation bleibt auf 2.9.6. Diese Grundlage wurde ausschließlich
in temporären WSL-Zielen geprüft und provisioniert keinen Kundencontainer.
Der [B1-Prüfbeleg](verification-records.md#b1-ownership-2026-11-07) enthält Quellhashes,
Testprotokoll-Referenzen und 33 Prüfungen über den ausgelieferten Installer und
die echte CLI: explizites Initialisieren, Wiederöffnen zweier gesperrter Kunden,
Revisionskonflikt, fehlende Aktivierungsbefehle, Ablehnung gruppenbeschreibbarer
Registerverzeichnisse und bytegleicher Register-/Env-Erhalt beim Upgrade.
Die erzeugte Compose-Konfiguration ist valide; das temporäre Ziel
wurde entfernt. Die WSL-Regressionssuite umfasst 169 Tests mit vier übersprungenen
Umgebungsfällen, zusätzlich bestehen alle 14 Installer-Tests unter root.
Python-/Bash-Syntaxprüfungen bestehen. Die 20 gezielten Core-Tests decken unter
anderem fremde Ressourcen, Session-Ablauf/Widerruf und konkurrierende Änderungen
ab; sie ersetzen keine späteren HTTP- oder Kundenlaufzeit-Nachweise.
Die unabhängige Luna-Codeprüfung ergab keine offenen wesentlichen Befunde für
diesen begrenzten Stand. Eine separate Architekturprüfung fand die zunächst
fehlende Ablehnung gruppenbeschreibbarer Registerverzeichnisse; die Korrektur und
ihre Testabdeckung wurden anschließend bestätigt.

### B1-Passwortprüfung und Schema 2

Die Passwortprüfung erweitert denselben Core; weder FTP-Passwörter noch die
private Admin-Authentifizierung werden übernommen oder verändert. Der Betreiber
erstellt über die interne Methode `issue_password_setup` einen zufälligen
Einmalzugang, standardmäßig 15 Minuten gültig, maximal eine Stunde. Bereits die
Ausgabe entzieht dem Principal alte Sessions und sein bisheriges Passwort.
Der neue Zugang ersetzt einen eventuell vorherigen Setup-Zugang. Nur der Hash
des Tokens wird gespeichert; der Core liefert den Wert einmalig an den Betreiber.

`complete_password_setup` akzeptiert einen noch gültigen Zugang nur bei aktivem
Kunden, aktiviertem Principal und unveränderten Widerrufsgenerationen. Es setzt
das Passwort, verbraucht den Zugang und stellt keine Session aus. Danach prüft
`authenticate` das Passwort und benutzt denselben Session-Ausgabepfad wie der
vertrauenswürdige Issuer. `change_password` benötigt eine gültige Session und das
bisherige Passwort; es widerruft alle bisherigen Sessions des Principals und
erfordert eine neue Anmeldung. Andere Principals bleiben unverändert.

Passwörter umfassen mindestens 15 Zeichen und höchstens 1024 UTF-8-Bytes, ohne
stilles Abschneiden oder Entfernen von Leerzeichen. Der Core verwendet
`hashlib.scrypt` mit zufälligem 16-Byte-Salt, `N=131072`, `r=8`, `p=1` und
32-Byte-Ergebnis; Kostenparameter werden nicht aus Datenbankinhalten übernommen.
Das nutzt die vorhandene Python/OpenSSL-Laufzeit ohne neue Paketabhängigkeit;
fehlt scrypt, schlägt die Prüfung geschlossen fehl. Grundlage sind die
[OWASP-Parameter](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt),
die [Passwortlängen-Empfehlung ohne MFA](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#implement-proper-password-strength-controls)
und die [Python-Schnittstelle](https://docs.python.org/3.12/library/hashlib.html#hashlib.scrypt).

Anmeldung und Passwortwechsel teilen feste 60-Sekunden-Fenster mit höchstens
fünf Versuchen pro normalisiertem, bekanntem Login. Auch erfolgreiche Versuche
zählen; Fehlversuche werden trotz Ablehnung festgeschrieben. Alte Zählerfenster
werden verworfen. Unbekannte Namen erzeugen keine Zähler und können keine globale
Anmeldesperre auslösen; die Zählerzahl ist durch bekannte Principals begrenzt.
Neustart oder Groß-/Kleinschreibung setzen die Zähler nicht zurück. Innerhalb des
erlaubten Budgets sowie bei unbekannten Logins erfolgt auch bei fehlenden
Zugangsdaten eine gleich teure Dummy-KDF; dies ist kein Nachweis konstanter
HTTP-Antwortzeiten. Die SQLite-Schreibtransaktion serialisiert Hashprüfungen;
dieser kleine Betreiberbestand braucht vor öffentlichem Einsatz zusätzlich
begrenzt wartende HTTP-Anfragen und Schutz vor wiederholten Anfragen eines
Angreifers. Die Kontogrenze allein verhindert keine gezielte Login-Blockade.

Frische Register verwenden Schema 2. Ein vorhandenes Schema-1-Register wird
beim Installer-Upgrade nicht verändert und von normalen neuen Zugriffen abgewiesen.
Der Betreiber aktualisiert es ausdrücklich mit:

```bash
./tools/meowhome.py hosting migrate --json
```

Die Migration ergänzt nur die Credential-/Drosselungstabellen und widerruft alte
Sessions in einer SQLite-Transaktion. Kunden-, Principal- und Ressourcen-IDs
bleiben erhalten; Principal-Revision und Widerrufsgeneration steigen einmalig.
Ein erneuter Aufruf ist ein No-op. Es werden keine Passwörter erfunden oder
Kunden aktiviert. Bei Fehlern bleibt Schema 1 bestehen; fremde oder zukünftige
Schemata werden unverändert abgewiesen.

Es gibt weiterhin keine CLI-Zugangsausgabe oder öffentlichen Kundenrouten.
TLS, Cookies, CSRF/Origin, begrenzte HTTP-Warteschlangen, sichere Audit-Anbindung,
Backend-Provisionierung und widerrufssichere Backup-/Restore-Integration bleiben
vor öffentlichem Kundenbetrieb erforderlich.

Der [Authentifizierungs-Prüfbeleg](verification-records.md#b1-auth-2026-11-07) dokumentiert
41 Prüfungen am tatsächlich installierten CLI-/Bibliothekspfad. Eine aus Commit
`3ca8767` installierte Schema-1-Instanz wurde mit dem neuen Installer aktualisiert,
erst danach explizit migriert und wieder geöffnet. Einrichtung, Einmalverbrauch,
Passwortwechsel, sofortiger Reset-Widerruf und Zugriffstrennung liefen mit echten
scrypt-Aufrufen. Ein Burst mit 35 erfundenen Namen ließ die Zähler unverändert
und blockierte weder die richtige Anmeldung von B noch dessen vorhandene Session.
Alle temporären Dateien wurden entfernt; Passwörter und Tokens stehen nicht im Beleg.

Die abschließende WSL-Suite besteht mit 183 Tests, vier Umgebungsfällen bleiben
übersprungen. Enthalten sind 14 Authentifizierungs-/Migrationstests; separat
bestehen weiterhin 14 Installer-Tests unter root. Python-/Bash-Syntaxprüfungen
bestehen. Die unabhängige Luna-Prüfung fand die zuvor gemeinsame Login-Sperre;
nach der Korrektur bestätigte sie die Auflösung dieses Befunds.

B1 bleibt für reale Backend-Zuordnungen offen. Als nächstes fehlen insbesondere
revisionsgeprüfte Bindings und die gemeinsame Domain-/Aliasbelegung. Private
Ressourcen werden dabei weiterhin nicht automatisch zu Kundenressourcen.

### Private VHost-Voraussetzung vom 08.11.2026

Die bisher getrennten Schreibwege für Advanced-VHosts, Aliase und generierte
Website-Einstellungen benutzen jetzt denselben Core über den festen
Admin-Control-Aufruf `/v1/vhost-apply`. Eine gemeinsame POSIX-Sperre umfasst
Revisions-/Namensprüfung, private Sicherung, Dateiänderung und Apache-Test/Reload.
Auch kontrollierte Apache-Starts/Neustarts und Compose-Aktivierung prüfen unter
dieser Sperre. Certbot darf weiterhin nur einen Reload anfordern.

Die Belegung wird aus den privaten Apache-Dateien abgeleitet, einschließlich
überlappender Aliase/Wildcards und verifizierbarer literaler Includes. Nicht
eindeutig auswertbare Konfigurationen werden abgelehnt; ein vollständiger
Apache-Parser wird nicht behauptet. Fehlgeschlagene Änderungen stellen alte
Dateibytes, Besitzer und Rechte wieder her, soweit kein zwischenzeitlicher manueller
Eingriff vorliegt; ein fehlgeschlagener Rückfall bleibt sichtbar.

Dieser Schritt bereitet den gemeinsamen Domainpfad vor. Er reserviert noch keine
Kundendomains, bindet keine Backend-Ressourcen und erfüllt MT-14 damit noch nicht
vollständig. Direkte Betreiber-/Root-Eingriffe und Docker-Neustartautomatik liegen
außerhalb der kooperativen Sperre. Die laufende Private Stable bleibt unverändert.

Der [Prüfbeleg](verification-records.md#vhost-boundary-2026-11-08) enthält Quellhashes und
die HTTP-/Dateibeobachtungen einer frischen isolierten Installation. Geprüft sind
Anlegen, Aktualisieren mit erneutem Lesen der Editierseite, Löschen, veraltete
Revisionen, Namenskonflikte, CSRF-Ablehnung und bytegenauer Rückfall. UI und Control
laufen dabei als echte HTTP-Dienste; ausschließlich Docker/Apache werden an der
Prozessgrenze simuliert. Das ist kein Nachweis eines echten Apache-Reloads oder
einer Container-Aktivierung. Die WSL-Suite besteht mit 211 Tests und vier
übersprungenen Fällen; separat bestehen alle 15 Installer-Tests unter root.
Frische unabhängige Luna-Prüfungen von Code, Ownership und den HTTP-Belegen fanden
keine wesentlichen Fehler innerhalb dieses Umfangs.

### Domainreservierungen und Schema 3 vom 09.11.2026

Der Hosting-Core verwaltet jetzt konkrete Hostnamen in `site_domains` des
bestehenden Registers. Ein Eintrag referenziert eine unveränderliche
Site-Ressourcen-ID und deren Kunden-ID. Private VHosts bleiben ausschließlich
Apache-Dateien. Die gemeinsame Projektion liest beide Quellen; Normalisierung,
Alias-/Wildcardüberschneidungen und Include-Auswertung benutzen weiterhin
`vhost_names.py`. Vorschau, private Transaktionen und kontrollierte Aktivierung
berücksichtigen dadurch auch reservierte Kundennamen.

Die Betreiber-CLI bietet `hosting domains`, `site-create`, `site-domains` und
`site-release-domains`. Erstellen reserviert Site-ID und Namen atomar. Ändern und
Freigeben benötigen `--revision`; ein normalisierter No-op erhöht die Revision
nicht. Bei einem Konflikt bleibt auch ein neuer Ressourcen-Datensatz aus.
Sperrung oder Ausfall eines Kunden gibt keinen Namen frei. Die CLI vergibt keine
Kundenzugänge und aktiviert keine Laufzeit. Es werden 1–100 konkrete Eingaben je
Site akzeptiert und nach IDNA-/Kleinschreibungsnormalisierung dedupliziert;
Wildcards werden nicht an Kunden delegiert. Namen sind Betreiberreservierungen,
keine automatisch geprüften Nachweise über externen Domainbesitz.

Voraussetzung für Änderungen ist `.env:MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1`.
Diese Einstellung zusammen mit dem Register sichern und erhalten: Ist sie aktiv,
verweigern private Schreib-/Aktivierungspfade ein fehlendes Register. Ein
vorhandenes Register wird auch bei 0 geprüft; der Schalter gibt bestehende Namen
nicht frei. Beschädigte, unlesbare, unsicher berechtigte und nicht migrierte
Register werden abgelehnt. Ohne Register und mit dem Standardwert 0 bleibt
privater Betrieb möglich. `doctor` meldet ungültige Einstellungen/Register ohne
sie anzulegen oder zu migrieren. Direkte Betreiberänderungen an Einstellung und
Datenbank bleiben außerhalb einer Schutzgarantie gegen den Betreiber selbst.
Ein verlorenes Register muss wiederhergestellt werden; `hosting init` kann alte
Reservierungen nicht rekonstruieren und ist kein Wiederherstellungsbefehl.

Die Sperrreihenfolge lautet für Domainänderungen und `customer_operation` jetzt
Namespace-Sperre, danach SQLite-Transaktion. Das verhindert die umgekehrte
Warteabhängigkeit bei konkurrierenden Vorgängen. Autorisierte Backend-Callbacks
dürfen darin keine Betreiber-VHost-, Lifecycle- oder Register-Transaktionen
aufrufen, auch nicht per HTTP. Dies ist eine derzeit global serialisierte
Grundlage; sie belegt keine Kapazität eines späteren Kundenportals.

Neue Register verwenden Schema 3. `hosting migrate` übernimmt Schema 2 in einer
Transaktion und erhält IDs, Revisionen, Passwort-/Setup-Daten, Login-Budgets und
Sessions. Bei Schema 1 erfolgt zusätzlich der bereits bestehende einmalige
Session-Widerruf. Wiederholung auf Schema 3 ist ein No-op; Fehler beim neuen DDL
rollen vollständig zurück. Installation und Upgrade erhalten vorhandene
Register-/`.env`-Bytes und führen keine Migration aus. Ein vorhandenes Schema 1/2
muss vor kontrollierter Aktivierung mit dem neuen Code ausdrücklich migriert
werden; es wird nicht als leeres Register interpretiert.

Beispiel für eine isolierte Entwicklungsinstallation nach ausdrücklichem Setzen
des Schalters auf 1:

```bash
./tools/meowhome.py hosting init --json
./tools/meowhome.py hosting create 'Kunde A' --json
./tools/meowhome.py hosting site-create <kunden-id> kunde.example www.kunde.example --json
./tools/meowhome.py hosting site-domains <site-id> neu.example --revision 1 --json
./tools/meowhome.py hosting site-release-domains <site-id> --revision 2 --json
```

Backend-Bindings, getrennte Laufzeiten, verwaltete Routingdateien, Wiederherstellung
gegen aktuelle globale Belegung und unterbrochene Provisionierung bleiben offen.
Die globale Laufzeitabnahme MT-14 ist deshalb noch nicht vollständig erfüllt.
Private Stable und reale Zugangsdaten wurden für diesen Schritt nicht verändert.

Der [Prüfbeleg](verification-records.md#b1-domains-2026-11-09) enthält Quellhashes,
Prozess-Rennen zwischen Kunden-/privaten Reservierungen, Migrationsprüfungen und
den installierten CLI-/HTTP-Ablauf. Die WSL-Suite besteht mit 225 Tests und vier
übersprungenen Fällen; alle 15 Installer-Tests bestehen zusätzlich unter root.
Der abschließende HTTP-Test simuliert Docker und Compose und setzt zusätzlich
einen unerreichbaren Docker-Socket. Er zeigt Konfliktablehnung, explizite Freigabe
und Registerverlust ohne Dateiveränderung, aber keinen echten Apache-Reload.
Frische unabhängige Luna-Prüfungen von Code, Ownership und abschließendem
Laufzeitbeleg fanden innerhalb dieses Umfangs keine wesentlichen Fehler.
Ein zuvor abgebrochener Testhelfer-Build und seine gezielte Bereinigung sind im
Prüfbeleg separat dokumentiert; dieser Versuch zählt nicht als Abnahmenachweis.

### Speicherdefinitionen und Schema 4 vom 10.11.2026

Dieser historische Entwicklungsstand verwendete Schema 4. Die vorstehenden Schema-
1/2/3-Abschnitte beschreiben ihre jeweiligen historischen Erweiterungen.
`hosting migrate` ergänzt ältere Register ausdrücklich um `customer_storage`;
Installation und Lesen migrieren nicht. Kunden-/Ressourcen-IDs bleiben erhalten;
nur der historische Schema-1-Pfad widerruft alte Sessions wie oben beschrieben.

Der vorhandene Hosting-Core reserviert pro gesperrtem Kunden genau eine
unveränderliche Speicherdefinition mit Storage-ID, UUID, Größe und Inode-Limit.
Der Request-ID-/Revisionsvergleich erlaubt identische Wiederholungen und
verweigert widersprüchliche Anforderungen. Die Betreiber-CLI legt ausschließlich
Registerdaten an, keine Images oder Dienste:

```bash
./tools/meowhome.py hosting migrate --json
./tools/meowhome.py hosting storage-reserve CUSTOMER_ID --size-mib 64 --inodes 1024 \
  --request-id storage-request-0001 --revision 1 --json
./tools/meowhome.py hosting storage CUSTOMER_ID --json
```

Der interne, nun mit Tools/UI/Control paketierte Speicheradapter kann ein
vorbelegtes ext4-Image atomar vorbereiten und eine passende Zuordnung prüfen,
anhängen oder lösen. Vorhandene finale Images werden nie neu formatiert;
vollständiges Staging wird erst nach read-only `e2fsck` und Allokationsprüfung
veröffentlicht, unvollständiges Staging verweigert. Die reale
[B0-Probe](B0-PLATFORM.md#registerbindung-und-image-vorbereitung-10112026)
umfasst Registerbindung und Wiederholung mit synthetischen Daten.

Ziel bleibt ein gemeinsames Kundendateisystem für Web, Datenbank, Logs und FTP;
Backups erhalten später ein unabhängiges Budget. Dieser frühe Speichernachweis
deckte UID-Vergabe, Hostbudget, Dienstbindung und Start noch nicht ab. Der folgende
Schritt ergänzte den installierbaren Vorbereitungs-Hilfsdienst. Direkte
Statusaktivierung eines Kunden mit Speicherdefinition wird
verweigert. Private Stable und die laufenden Dienste wurden nicht aktualisiert.

### Installierte Image-Vorbereitung vom 10.11.2026

`hosting storage-prepare` ergänzt die Reservierung um die tatsächliche
Image-Vorbereitung über einen kurzlebigen Compose-Hilfscontainer. Das Profil
`hosting-maintenance` bleibt standardmäßig aus. Es gibt keinen HTTP-Zugang,
Docker-Socket oder Netzwerkzugang; ausschließlich `.hosting-storage` wird
eingehängt. Die Loop-Rechte `SYS_ADMIN`/`MKNOD` bleiben eine weitreichende
vertrauenswürdige Betreibergrenze.

Vor dem Aufruf muss der Betreiber in der Zielinstallation den Multi-Modus,
die ausdrücklich ausgewählte `MEOWHOME_ENGINE_ID` und den kanonischen
`MEOWHOME_HOST_PROJECT_DIR` konfigurieren. Der Befehl ermittelt keinen neuen Pin.
Beispiel nach derselben Reservierung wie oben, als WSL-Betreiber am Zielprojekt:

```bash
./tools/meowhome.py hosting storage-reserve CUSTOMER_ID --size-mib 64 --inodes 1024 \
  --request-id storage-request-0001 --revision 1 --json
sudo env -u DOCKER_CONTEXT DOCKER_HOST="$DOCKER_HOST" \
  ./tools/meowhome.py hosting storage-prepare CUSTOMER_ID --json
```

`DOCKER_HOST` muss vorher ausdrücklich auf den vorgesehenen Desktop-Endpunkt
zeigen. Root, Multi-Modus, passender Pin und Projektpfad werden vor der
Vorbereitung geprüft. Der Kunde bleibt gesperrt; der Befehl hängt kein Image
an und startet keine Kundendienste. Der
[installierte Prüfbeleg](B0-PLATFORM.md#installierter-vorbereitungs-hilfsdienst-10112026)
ersetzt keine automatische Boot- oder Kundenabnahme.

`.hosting-storage` ist privater persistenter Datenbestand und bereits im
globalen Projektarchiv enthalten. Kundenbezogene Quieszenz, konsistentes
Image-Backup/Restore und Hostbudgets sind damit noch nicht abgenommen.

### Interne Laufzeitidentitäten und Schema 5 vom 10.11.2026

Historischer Schema-5/v1-Zwischenstand vor dem unten beschriebenen installierten
Aufrufer und dem aktuellen Schema-6/v2-Schritt.

Neue Register verwenden Schema 5. Explizites `hosting migrate` ergänzt Schema 4
um die leere Tabelle `customer_runtime`, ohne vorhandene Daten oder Sessions zu
ändern; der Installer migriert nicht. Der Fremdschlüssel verlangt bereits eine
`customer_storage`-Definition. Die interne API reserviert für einen gesperrten
Kunden ein unveränderliches gleiches UID/GID-Paar mit Profil `isolated-v1`.
Vertrauenswürdige Aufrufer müssen Integer-Grenzen innerhalb 10000–60000 und die
beobachteten belegten IDs liefern; Reservierungen im Register schließen sich aus.
Ein Standardbereich und eine automatische Host-Allokationspolitik fehlen.

Es gibt noch keinen physischen oder CLI-Aufrufer. Weder Betriebssystemkonten
noch Dateneigentümer oder Kundenaktivierung werden verändert. Identische
Intent-Wiederholungen behalten die Identität auch bei geänderten Beobachtungen.
Ein künftiger physischer Aufrufer muss deshalb Host-NSS, private Betreiber-ID
und das gepinnte FTP-Image unmittelbar erneut auf Kollisionen prüfen.

Der [Prüfbeleg](verification-records.md#runtime-identity-2026-11-10) trennt die vollständige
Suite mit 300 Tests/vier Skips vor dem letzten FK-Test von den abschließenden
11 Identitätstests und der unabhängigen Prüfung mit 37 Identitäts-/Auth-/
Storage-Binding-Tests. Die lesenden Host-/FTP-Beobachtungen sind Momentaufnahmen,
keine Reservierung auf dem Host oder künftige Kollisionsgarantie.

### Interne Dateisysteminitialisierung vom 10.11.2026

Historischer Zwischenstand ohne installierten Layout-Dispatch; der folgende
Vorbereitungsschritt ergänzt diesen Aufruf.

`initialize_layout` prüft vor Schreibzugriff die genaue Backingfile-/Loop-
Zuordnung, den ext4-Dateisystemroot und den exakten rw-Mount mit
`nosuid,nodev,noexec`. Der Root gehört 0:0 und darf für Gruppe/Andere nicht
schreibbar sein. Feste Verzeichnisse für Web, DB, Sockets, Logs und FTP-Konfiguration
erhalten getrennte Kunden-/Root-Rechte. Ein atomarer Identitätsmarker geht der
Initialisierung voraus; nach dem Ready-Marker prüfen Wiederholungen nur noch
und reparieren keine Abweichungen. Weder Konten noch rekursive Chowns entstehen.

Der [reale Layout-Beleg](verification-records.md#storage-layout-2026-11-10) umfasst 21
bestandene Prüfungen mit tatsächlich zurückgelesenen Eigentümern/Modi,
erhaltenen Daten und verweigerter Umbindung von 23001 auf 23002. Diese Methode
ist ausschließlich intern, ohne CLI-/Helper-Dispatch. Die zusätzlichen
Initialisierungsrechte wurden nur dem Testfixture gegeben; der installierte
Helper bleibt unverändert. Hosting-ID-Auflösung und erneute Kollisionsprüfung
sind Pflichten eines künftigen physischen Aufrufers. Generierte Kundendienste,
Bootreihenfolge und Produktaktivierung fehlen weiterhin.

### Interner Laufzeit-Renderer vom 10.11.2026

Historischer Renderer-Teilnachweis vor dem installierten Vorbereitungsschritt.

`hosting_runtime.py` projiziert kanonische Kunden-/Identitäts-/Speicher-/Site-
Datensätze und ausdrücklich unveränderliche Image-IDs rein in Compose- und
Apache/FPM-Konfigurationsdaten. Es gibt keinen installierten Aufrufer oder
Aktivierungspfad. Der künftige Aufrufer muss Engine, Layout, Eigentümer und
Kollisionen prüfen und geschützte Konfigurations-/Secret-Verzeichnisse erzeugen.

Die Konfiguration trennt Kundennetzwerke und rollenbezogene Volume-Subpaths.
Alle drei Dienste verwenden die Kunden-UID/GID; PHP und SQL haben kein Netz,
SQL verwendet ausschließlich Unix-Sockets. Apache erhält ein kundenlokales
internes Netz, keine veröffentlichten Ports. Restart ist deaktiviert,
`.htaccess` bleibt unterstützt. App- und SQL-Root-Zugang sind getrennt.

Der [25-Prüfungen-Beleg](verification-records.md#runtime-render-2026-11-10) zeigt echte
HTTP-/PHP-/SQL-Schreibzugriffe, UID und Rechtebegrenzungen, Rewrite und begrenzte
Netz-Gegenproben zweier synthetischer Kunden. Sieben Unit-Tests und eine frische
unabhängige Prüfung derselben sieben Tests bestanden ohne wesentliche Findings.
Die unveränderlichen Stable-Images dienen nur als Fixtures. FTP, TLS/öffentlicher
Eingang, Startup, Hostbudgets, Backup, vollständige Netzmatrix und frische
Release-Images sind damit nicht abgenommen. Private Stable wurde nicht aktualisiert.

### Installierte inaktive Laufzeitvorbereitung vom 10.11.2026

`hosting runtime-prepare` verbindet nun den reinen Renderer, Registeridentität,
geschützte Bundle-Veröffentlichung und physische Speicher-/Layoutvorbereitung.
WSL-root, Multi-Modus, kanonischer Projektpfad, expliziter Engine-Pin und vier
lokale unveränderliche `MEOWHOME_CUSTOMER_WEB_IMAGE`,
`MEOWHOME_CUSTOMER_PHP_IMAGE`, `MEOWHOME_CUSTOMER_DB_IMAGE` und
`MEOWHOME_CUSTOMER_FTP_IMAGE` sind Pflicht.
Die UID/GID-Suche verwendet standardmäßig 23000–59999, konfigurierbar innerhalb
10000–60000. Host-NSS, private Betreiber-ID und alle vier Image-Inventare werden
vor Reservierung und erneut vor Layout-Eigentümervergabe geprüft; eine später
kollidierende reservierte ID wird verweigert, nicht automatisch neu vergeben.

Vor dem Aufruf konfiguriert der Betreiber in `.env` die vier vollständigen
`sha256:...`-IDs, gewünschten UID-Grenzen sowie Multi-Modus, Engine und Projektpfad.
Nach einer bestehenden Speicherreservierung, am Zielprojekt:

```bash
sudo env -u DOCKER_CONTEXT DOCKER_HOST="$DOCKER_HOST" \
  ./tools/meowhome.py hosting runtime-prepare CUSTOMER_ID \
  --request-id runtime-request-0001 --revision 1 --json
./tools/meowhome.py hosting runtime CUSTOMER_ID --json
```

Der Request bleibt bei Wiederholung identisch. `.hosting-runtime/<kunde>` wird
atomar mit Konfiguration, Manifest und getrennten geschützten SQL-Secrets
veröffentlicht. Wiederholung validiert Byteinhalt/Metadaten und erhält Secrets;
Abweichungen werden verweigert. Der installierte Helper erhält nur beim
Layout-Aufruf zusätzliche Initialisierungsrechte und das konkrete Kundenvolume.
Persistente Daten bleiben bei Fehlern erhalten. Der folgende Rohbeleg beschreibt
den damaligen v1-Stand ohne Siteordner. Aktuelle neue v2-Vorbereitungen erzeugen
geschützte Siteordner wie unten beschrieben; Anwendungscontainer starten nicht
und der Kunde bleibt gesperrt.

Der [installierte Rohbeleg](verification-records.md#runtime-installed-2026-11-10) besteht
18 Prüfungen einschließlich echtem Layout, geschützten Dateien, identischer
Wiederholung sowie unveränderter Verweigerung von Kollision/Konfigurationsdrift.
Die temporäre Restore-Sperre verweigert gewöhnliches Restore, sobald Quelle
oder Ziel `.hosting-storage`/`.hosting-runtime` enthält, auch als Symlink.
Dediziertes Kunden-Recovery und image-konsistentes Backup/Restore sind noch
nicht unterstützt. Gewöhnliches privates Backup bleibt unverändert.

### Inaktive FTP-Ressourcenbindung vom 10.11.2026

`ftp/users.sqlite` bleibt Eigentümer von FTP-Zugangsdaten. Die additiven Tabellen
`user_resource_bindings` und `user_sites` verknüpfen Accounts mit FTP-/Site-IDs;
die kanonische Kundenzuordnung bleibt im Hosting-Core. `private_users` ist nur
eine abgeleitete Sicht. Private Listen, Apply und Doctor/Access-Review verwenden
diese private Projektion. Private Änderungen an gebundenen Namen werden vor
Prompt/Pfad-Nebenwirkungen und erneut innerhalb der Schreibtransaktion verweigert.

Die interne Kundenerzeugung legt deaktivierte Accounts an. Identische
Zuordnungswiederholungen erhalten das Passwort; widersprüchliche Bindungen werden
verweigert. Interne Abfragen validieren alle Bindungen, auch fremde Kunden, und
verweigern verwaiste oder kundenübergreifende Site-Verweise. Der neue
`get_resource`-Zugriff ist eine vertrauenswürdige Betreiberabfrage und ersetzt
keine Kundenautorisierung. Der gemeinsame reine Auth-Renderer wird von privatem
Apply und dem FTPS-Testfixture verwendet.

Der [FTP-Prüfbeleg](verification-records.md#ftp-bindings-2026-11-10) enthält neun passende
Quellhashes und die Loghashes: 362 Tests mit 31 Skips in der WSL-Suite,
72 fokussierte Tests sowie ein realer privater FTPS-Fixture-Test. Letzterer prüft
Uploads/Löschen, nacheinander verwendete Zugriffsscopes und UID-Kollisionen mit
dem ausgewählten unveränderlichen Stable-FTP-Image. Er ruft den gemeinsamen
Renderer auf, kein Live-Apply. Eine frische unabhängige Sol-Prüfung fand innerhalb
dieses Umfangs keine wesentlichen Findings. Die überlappenden Testzahlen werden
nicht addiert.

Dies ist ein historischer Bindungsbeleg, keine Kunden-FTPS-Abnahme. Der unten
beschriebene FTP-Renderer und die spätere installierte inaktive Vorbereitung
ergänzen diesen Stand. Kunden-CLI/öffentliche Mutation, Aktivierung und
Session-Widerruf fehlen weiterhin.
Nächste Laufzeitaufgaben bleiben öffentlicher Eingang,
Lifecycle/Boot, quiescentes Kunden-Restore, vollständige Admission und
Portalintegration. Frische Release-Images und eine private Aktualisierung wurden
nicht durchgeführt.

### Explizite Volume-Wiederzuordnung vom 10.11.2026

`hosting runtime-recover` ergänzt ausschließlich die Wiederzuordnung vorhandener
inaktiver Kundenspeicher. Identität, Image und geschütztes Bundle/Secrets müssen
bereits existieren. Der verifizierende Layout-Aufruf verlangt fertige Marker und
repariert oder veröffentlicht nichts. Normale Vorbereitung verweigert weiterhin
abweichende Volume-Metadaten.

```bash
sudo env -u DOCKER_CONTEXT DOCKER_HOST="$DOCKER_HOST" \
  ./tools/meowhome.py hosting runtime-recover CUSTOMER_ID --json
```

Die bestehenden Root-/Multi-/Pin-/Image-/Projektpfadprüfungen bleiben Pflicht.
Nur beim expliziten Recovery darf ein exakt beschriftetes lokales Volume mit
passendem ext4-Typ und Mountoptionen bei ausschließlich geänderter Loop-Nummer
neu gebunden werden. Jede laufende oder gestoppte Containerreferenz verhindert
dies; der Aufruf entfernt keine Container.

Der [Rohbeleg](verification-records.md#runtime-recovery-2026-11-10) zeigt 25 bestandene
Prüfungen: ein fremdes Testimage besetzt die alte Nummer `/dev/loop2`, der Kunde
erhält `/dev/loop3`. Normale Vorbereitung verweigert den alten Volume-Verweis;
explizites Recovery erhält fremden Imagehash, Kunden-Webmarker und Konfiguration/
Secrets, seine Wiederholung bleibt stabil. Die Suite bestand mit 378 Tests/
40 Skips, ergänzend 56 fokussierte Root-Tests. Eine unabhängige Prüfung bestand
mit sieben Fake-Docker-Tests; der Rohbeleg-Follow-up war hier noch ausstehend.

Dieser neue Pfad wurde ohne Desktop-/Kernelneustart geprüft. Automatischer Boot,
Recovery mit zurückbehaltenen Appcontainern und Aktivierung bleiben offen.
Volume-Metadaten-Recovery ist kein Kunden-Backup/Restore; die gewöhnliche
Restore-Sperre für physische Kundenbäume bleibt unverändert bestehen.

### Geschützte Sitewurzeln und Schema 6 vom 10.11.2026

Aktuell verwenden neue Register Schema 6. Explizites `hosting migrate` erweitert
bei Schema 5 nur die erlaubten Profile und erhält sämtliche Reservierungsfelder;
Installation und lesende Aufrufe migrieren weiterhin nicht. `hosting.py` besitzt
die unveränderliche Identität samt Profil, `hosting_storage.py` die Layoutregeln.
Neue CLI-Vorbereitungen reservieren `isolated-v2`. Bestehende `isolated-v1`-
Reservierungen und Layouts werden weder umgeschrieben noch automatisch migriert.
Die bisherigen Schema-5/v1-Belege bleiben historische Teilnachweise.

Für v2 gehört `web` root:root mit Modus 0755; registrierte `web/<site-id>` gehören
root:Kunden-GID mit Modus 2770. Der Kunde kann Inhalte schreiben, aber den
Siteeintrag unter `web` weder umbenennen noch durch einen Symlink ersetzen.
Der bestehende Helper ergänzt die festen Operationen `sites`/`verify-sites`
mit validierten Site-IDs. Vorbereitung erzeugt fehlende Siteordner; Recovery
verifiziert vorhandene und verweigert Drift, ohne rekursive Chowns oder Reparatur.

Der [Docker-Subpath-Rohbeleg](verification-records.md#ftp-subpath-2026-11-10) zeigt, dass ein
verschachtelter Symlink innerhalb desselben Kundenvolumes bei `volume.subpath`
das benachbarte DB-Verzeichnis auswählen kann. Ein fester `web`-Mount blockierte
diesen Link im Versuch. Subpaths allein sind daher kein Nachweis der geplanten
FTP-Sitegrenze. Geschützte Siteeinträge bereiten diese Grenze vor; der folgende interne Renderer
projiziert nun Kunden-FTP-Mounts und Credentials. Installierte Veröffentlichung
und Dienstaktivierung fehlen weiterhin.
`ftp/users.sqlite` bleibt Eigentümer der Zugangsdaten, `.env` der Konfiguration
und Compose des Dienstlebenszyklus.

Der [v2-Rohbeleg](verification-records.md#sites-v2-2026-11-10) enthält 27 bestandene
Prüfungen: reale Eigentümer/Modi, erlaubtes Inhaltsschreiben bei verweigertem
Sitewurzelersatz, unveränderte Wiederholung und Secrets sowie explizite
Wiederzuordnung nach Loop-Neunummerierung. In diesem Versuch starteten keine
Anwendungscontainer. Die aktuelle nicht privilegierte WSL-Suite lief mit
392 Tests (48 Skips); zusätzlich bestanden 154 fokussierte Root-Tests.
Ein separater [App-Rohbeleg](verification-records.md#sites-v2-apps-2026-11-10) besteht
27 Prüfungen mit manuell gestarteten Wegwerfdiensten aus den vom installierten
CLI vorbereiteten Bundles. Echte HTTP-/PHP-/SQL-Antworten zeigen UID 23000/23001,
eigene Datei-/Datenbankschreibzugriffe, verweigerte SQL-Globalrechte, Systemuser-
Lesezugriffe und Dateischreibrechte, `.htaccess`-Rewrite sowie Hostablehnung.
Die geprüften A-zu-B-Webadressen waren über IPv4 und IPv6 unerreichbar;
die vollständige Netzmatrix ist damit nicht geprüft. Cleanup meldete keine
Fehler; die aufgezeichneten privaten Container blieben unverändert.
Das ergänzt Laufzeitevidenz, aber keinen installierten Aktivierungs-/Bootpfad.

Das ist keine Abnahme von Kunden-FTP, automatischem Boot/Lifecycle,
image-konsistentem Backup/Restore, Hostbudgets oder öffentlichem Eingang.
Die gewöhnliche Restore-Sperre für vorbereitete Kundenbäume bleibt bestehen;
der eingefrorene Private-Stable-Stand und seine Artefakte bleiben unverändert.

### Interne FTP-Projektion und abgeleiteter Zustand vom 10.11.2026

`hosting_runtime.render_ftp_runtime` verwendet die bestehende Laufzeitvalidierung
und `meowftp.render_auth`. Kontodatensätze enthalten die kanonische Kunden-ID;
fremde Kunden-/Sitebindungen werden verweigert. Nur aktivierte Accounts eines
aktiven Kunden erhalten Login-Einträge und Site-Mounts. Deaktivierte Accounts und
gesperrte Kunden werden ohne Zugänge projiziert. Diese Deny-all-Projektion
widerruft keine bereits laufenden Sitzungen.

Nur ausgewählte geschützte v2-Sitewurzeln erscheinen in Einzel-/Mehrfach-Site-
Sichten. DB, Sockets, globales Projekt und `.env` sind nicht eingebunden. Das
interne FTP-Netz veröffentlicht keine Ports. Root-Dateisystem und spezielle
Hosts-/Hostname-/Resolver-/Zertifikats-Binds sind schreibgeschützt; tmpfs und
Dienstressourcen sind begrenzt. Der Root-FTP-Server wurde mit acht expliziten
Capabilities konfiguriert und geprüft: `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`, `SYS_CHROOT`,
`NET_BIND_SERVICE`, `AUDIT_WRITE`. Der vorhandene gepinnte Image-Entrypoint bleibt
Eigentümer von UID/GID-Mapping, PAM und vsftpd-Konfiguration; Dateischreibzugriffe
verwenden die reservierte Kundenidentität.

Der Installer paketiert `tools/ftp/runtime_state.py` als festen internen
Initialisierer. Sein Aufrufer muss Engine, Image, Volume und das Fehlen von
Container-Referenzen prüfen. Er kopiert `/etc` aus dem gepinnten FTP-Image nach
`ftp-etc/root` innerhalb des Kundenquotas und ergänzt ausschließlich die
abgeleitete Authentifizierung. Root-private Intent-/Staging-/Ready-Veröffentlichung
ist atomar; identische Wiederholung validiert Image-ID, UID/GID und Authentifizierung
und erhält Credentials. Abweichende Intents/Auth werden verweigert; reine
schreibgeschützte Verifikation initialisiert oder repariert nichts. Veränderliches
`/etc` und FTP-Logs liegen im Kunden-Dateisystem. `ftp/users.sqlite` bleibt der
Credential-Eigentümer, der Entrypoint übernimmt weiter die Dienstkonfiguration.

Der [54-Prüfungen-Rohbeleg](verification-records.md#ftp-runtime-2026-11-10) ergänzt echte
FTPS-Uploads/Downloads/Löschen, PHP-/FTP-Dateiaustausch, Einzel-/Mehrfach-Site-
Sichten, verweigerte deaktivierte/fremde Logins und eine laufende B-FTPS-Sitzung,
die einen alleinigen A-FTP-Neustart übersteht. Schreibgeschützte Zustandsprüfung
bestand vor dem Start sowie bei gestopptem A nach Entrypoint und Neustart;
anschließend funktionierten dieselben Credentials und Dateien wieder. B-HTTP
blieb erreichbar. Reale Containerbeobachtungen bestätigen die geprüften Mount-/
Capability-/Schreibschutzgrenzen; Protokolllogs enthielten keine synthetischen
Klartextpasswörter. Der Beleg meldet keine Cleanup-Fehler oder zurückbehaltenen
Container/Volumes und unveränderte aufgezeichnete private Container. Die
nicht privilegierte WSL-Suite lief mit 411 Tests (60 Skips); 51 fokussierte
Root-Tests bestanden. Fixture-TLS prüft die CA-Kette bei deaktivierter IP-
Hostnameprüfung; öffentliche TLS-Abnahme oder Hostneustart sind damit nicht belegt.

Derselbe interne Helfer prüft und erneuert den abgeleiteten Auth-Zustand offline.
Er vergleicht die erwartete Generation und tauscht das vsftpd-Verzeichnis unter
Linux atomar aus. Eine identische Wiederholung setzt einen unterbrochenen,
an den Auftrag gebundenen Intent fort oder liefert die bereits veröffentlichte
Generation. Image-Vorgaben, ursprüngliche Initialisierungsmarker, vorhandene
vsftpd-Konfiguration und Webdaten bleiben erhalten. Der Aufrufer muss die
Volume-Zugehörigkeit, gepinnte Engine und Image sowie das Fehlen aller
Container-Referenzen prüfen.

Der [Docker-Desktop-/WSL-Rohbeleg mit 70 Prüfungen](verification-records.md#ftp-refresh-2026-11-11)
erfasst den Offline-Austausch und echte FTPS-Anmeldungen mit geänderten
Zugangsdaten. Er enthält 18 Quellhashes, meldet keine Bereinigungsfehler oder
zurückbehaltenen Container/Volumes und weist unveränderte Metadaten privater
Container aus. Die temporären Probedateien blieben erhalten. 57 fokussierte
Tests und 474 Tests
der Gesamtsuite bestanden, 87 wurden übersprungen. Nach der Korrektur des
unabhängigen Review-Befunds zur Intent-Reservierung bestanden sieben Refresh-Tests.

`with_ftp_runtime` verbindet die vorhandenen Web-/FTP-Projektionen mit einer
geprüften Auth-Generation. Volume, Image, UID/GID und Auth-Digest müssen passen.
Der vorhandene Publisher unterstützt dafür ein striktes Version-2-Manifest mit
flachen `ftp-*`-Dateien und Generationsmetadaten. Auth-Dateien bleiben außerhalb
des Bundles; die PEM-Datei ist root-eigen mit Modus 0600. Version 1 bleibt
bytekompatibel. Beide Versionen verwenden denselben atomaren Austausch und
Wiederholungsablauf, erhalten SQL-Secrets und verweigern ein Downgrade, das FTP
entfernen würde. Der vertrauenswürdige Aufrufer muss das Zertifikat auswählen
und den gemeinsamen Validator aufrufen.
Host-Bundle und Auth-Zustand im Kunden-Dateisystem werden separat veröffentlicht;
dies ist keine dateisystemübergreifende Transaktion.

`tools/ftp/tls.py` liest begrenzte Zertifikats-/Schlüssel-Snapshots aus der gewählten
`letsencrypt`-Linie; reguläre Importe und Certbot-Live-/Archiv-Links sind erlaubt.
Der private PEM-Builder nutzt denselben Validator und veröffentlicht genau die
geprüften Bytes. Restore lädt dabei die aktuelle Implementierung neben seinem
aktuellen Builder, niemals Python-Code aus dem Archiv. Mit Endpunkt-Hostname
prüft die API zusätzlich DNS-SAN, Hostname, Vertrauenskette, Gültigkeit und
TLS-Server-Verwendungszweck. Der private Builder behält seine bisherige
Zertifikats-/Schlüsselprüfung. Die Root-Suite für Zertifikate, Backup und Installer
bestand mit 41 Tests; die nicht privilegierte Gesamtsuite mit 487 Tests (90 Skips).
Ausstellung, öffentliche Endpunktaktivierung und Erneuerungsabgleich sind damit nicht erledigt.

Der [Rohbeleg mit 79 Prüfungen](verification-records.md#ftp-bundle-2026-11-11) nutzt die
installierten Bibliotheken für v1→v2 und v2→v2, startet manuelle Fixtures aus
den gespeicherten Compose-Dateien und prüft Auth-Wechsel samt Widerruf über FTPS.
SQL-Secrets, exakte Wiederholungen und die laufende Sitzung von B bleiben erhalten.
18 Quellhashes stimmen überein; keine Container/Volumes oder Bereinigungsfehler
blieben zurück, private Container-Metadaten sind unverändert. Probedateien wurden
behalten. 119 Root-Tests und die nicht privilegierte Suite mit 481 Tests bestanden
(90 Skips). Eine frische Review fand eine Beleglücke beim Compose-Start; sie wurde
vor diesem Lauf korrigiert. Wegen Nutzungslimit konnte die Review nicht abschließen;
Primärprüfung und korrigierter Live-Lauf sind abgeschlossen.

Installiertes `hosting runtime-prepare` und `runtime-update` unterstützen nun
optional inaktives FTP. `.env:MEOWHOME_CUSTOMER_FTP_ENABLED=1` verlangt
`MEOWHOME_CUSTOMER_FTP_HOSTNAME`, `MEOWHOME_CUSTOMER_FTP_CERT_NAME` (vorhandene
Let’s-Encrypt-Linie) und `MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS` (kanonische IPv4).
Vor Vorbereitung/Update wird das aktuelle Zertifikat geprüft. Die vorhandene
FTP-Datenbank der ausgewählten Installation wird ausdrücklich schreibgeschützt
gelesen; dieser Pfad erstellt oder migriert sie nicht. Tatsächlich gesperrte
Kunden erhalten auch bei aktivierten Kontodatensätzen weder Logins noch Site-Mounts.

Die erste Veröffentlichung folgt erst nach geprüftem Speicher/Layout und
FTP-Zustand. Bestehende Web-Bundles benötigen für FTP ein explizites Update und
eine `isolated-v2`-Identität. Update verwendet alten Manifest-Digest und gespeicherte
Auth-Generation; exakte Wiederholungen erhalten SQL-Secrets. Auth-Dateisystem und
Host-Bundle werden separat geändert. Ein Abbruch lässt überprüfbaren Zustand für
denselben erneuten Auftrag zurück und aktiviert keine Dienste. Quellen werden
erneut gelesen, danach folgt unmittelbar vor physischen Schritten die Referenzprüfung.

Recovery folgt unabhängig vom globalen FTP-Schalter dem gespeicherten Bundle.
Web-only-/isolated-v1-Bestände bleiben wiederherstellbar. Bei FTP werden Auth und
Generation nur geprüft/gelesen; gespeicherte PEM-Bytes und passive Konfiguration
bleiben erhalten. Zertifikatserneuerung oder Ablauf blockieren dadurch kein
inaktives Volume-Rebinding; Recovery ist keine TLS-Abnahme oder Startfreigabe.
Der feste Helfer erhält weder Docker-Socket noch Netzwerk, nur das zugehörige
FTP-Volume-Unterverzeichnis und schreibgeschützte Tools; Auth kommt über stdin.

Der [installierte FTP-Rohbeleg mit 48 Prüfungen](verification-records.md#ftp-installed-2026-11-11)
prüft Vorbereitung, Upgrade/Update, Recovery gemischter Bundle-Versionen, exakte
Wiederholung und echte FTPS-Verweigerung für gesperrte Kunden. TLS prüft die
synthetische CA und den Hostnamen; reale FTP-Mounts enthalten keine Kundensites.
Alle 19 Quellhashes stimmen überein. Keine Testcontainer/Volumes blieben zurück,
die aufgezeichneten Metadaten der privaten Installation blieben unverändert.
136 fokussierte Root-Tests bestanden; die nicht privilegierte Suite lief mit
510 Tests und 109 Skips. Die unabhängige Prüfung fand und schloss
Fehler bei unterbrochenen Veröffentlichungen: v2 prüft jeden Kandidaten vor
physischen Schritten; offene v1-Upgrades benötigen ein vorhandenes Volume,
schreibgeschützte FTP-Inspektion und vollständige Kandidatenprüfung vor neuen
Siteordnern oder schreibenden Auth-Aufrufen. Aktivierung und öffentlicher Zugang
sind damit weiterhin nicht abgenommen.

Aktivierung/Widerruf, Lifecycle/Boot, öffentliche Portvergabe und Erneuerungsabgleich
bleiben offen. Die Produktionsabnahme umfasst außerdem Kunden-Backup/Restore,
Hostbudgets und Dashboard-/Portal-Anbindung.

### FTPS-Ports pro Kunde

Der Betreiber kann einen Steuerport und bis zu 100 zusammenhängende passive
Ports für einen gesperrten Kunden hinterlegen. Ein offener Start- oder
Stoppauftrag muss zuvor abgeschlossen sein. Bei einer bestehenden
Entwicklungsinstallation erzeugt `hosting migrate` die neue Tabelle in Schema 8.
Die Migration lässt die vorhandenen Kunden zunächst ohne Portzuweisung.

```bash
./tools/meowhome.py hosting ftp-endpoint CUSTOMER_ID --json
./tools/meowhome.py hosting ftp-endpoint-set CUSTOMER_ID --revision 0 --control-port 38021 --passive-min 38030 --passive-max 38039 --json
./tools/meowhome.py hosting ftp-endpoint-check CUSTOMER_ID --json
./tools/meowhome.py hosting ftp-endpoint-clear CUSTOMER_ID --revision 1 --json
```

`--revision` bezeichnet die zuletzt gelesene Revision der Portzuweisung.
Sie beginnt bei 0 und steigt auch beim Freigeben belegter Ports. Überschneidungen
zwischen Kunden oder mit den privaten Diensten aus der Projekt-`.env` werden
abgewiesen. Die Zuweisung öffnet keinen Port auf Windows oder Docker Desktop.
Bei aktiviertem Kunden-FTP übernehmen `runtime-prepare` und `runtime-update`
den gewünschten passiven Bereich und prüfen die aktuellen privaten Ports erneut.
`runtime-recover` behält den zuletzt angewendeten Bereich bei. Ohne Zuweisung
verwendet der interne FTPS-Dienst wie bisher 21000–21010.

`ftp-endpoint-check` prüft die Zuweisung zusätzlich auf der gepinnten Docker-Engine.
Das Feld `docker_tcp_conflicts` enthält die Portnummern, die sich mit einer
konfigurierten oder wirksamen TCP-Veröffentlichung überschneiden. Auch ein
gestoppter Container kann einen festen Port konfiguriert haben. Bei einem
Konflikt liefert die CLI Exitcode 1. Die Prüfung ist eine Momentaufnahme der
Docker-Engine. Ob sich ein Port neben Windows-Diensten oder anderen
Hostprozessen tatsächlich belegen lässt, zeigt sich beim Binden des Ports.
Der installierte Test erkannte die Belegung durch einen noch ungestarteten
Testcontainer und nach dessen Entfernung die Freigabe derselben Portnummer.
[WSL-Prüfung der Konten und Portzuweisungen](verification-records.md#ftp-accounts-installed-2026-11-25)

### FTP-Konto einem Kunden zuordnen

Im Mehrkundenmodus führt **FTP-Konten der Kunden verwalten** im Betreiber-Dashboard
zur Kontenübersicht. Nach der Kundenauswahl zeigt sie die Benutzernamen,
zugeordneten Websites, Kontorevisionen und freien FTP-Reservierungen. Bei
gesperrten Kunden weist sie auf die wirksame Anmeldesperre hin. Dieselbe
Übersicht liefert `./tools/meowhome.py hosting ftp-accounts CUSTOMER_ID --json`.
Der Browser-Test deckt Anmeldung, Kundenauswahl, Kontostatus, Reservierungen und
die mobile Ansicht ab. [WSL-Prüfbeleg zur Kontenübersicht](verification-records.md#ftp-account-dashboard-2026-11-25)

Bei einem gesperrten Kunden kannst du im Dashboard **FTP-Ressource reservieren**
und anschließend **FTP-Konto anlegen** wählen. Trage Benutzername und Passwort
ein und wähle mindestens eine seiner Websites aus. Die Anmeldung ist anfangs
gesperrt. Unter **[Benutzername] bearbeiten** kannst du das Passwort ändern,
die gewünschte Anmeldung freigeben oder sperren und den Website-Zugriff anpassen.
Die Freigabe am Konto allein startet keinen FTPS-Dienst.
Bei wiederholter Kontoanlage bestätigen Dashboard und CLI den Auftrag nur, wenn
Zuordnung und Passwort übereinstimmen.

Mindestens eine Website muss
zugewiesen sein. **Website-Zugriff speichern** ersetzt die bisherige Auswahl.
Der Schreibvorgang prüft die Kundenzuordnung und die angezeigte Kontorevision.
Bei einer zwischenzeitlichen Änderung die Übersicht neu laden. Die
gespeicherte Auswahl wird beim nächsten FTPS-Abgleich übernommen.
[Browser- und Laufzeitprüfung](verification-records.md#ftp-site-editor-2026-11-25)

Der Betreiber reserviert im Hosting-Register eine FTP-Ressource. Bei einem
erneuten Aufruf mit derselben Request-ID erhält er dieselbe Ressourcen-ID.
Mit dieser ID und den IDs der Websites legt er das Konto in der FTP-Datenbank
des Projekts an. Eine Website eines anderen Kunden wird abgewiesen.

```bash
./tools/meowhome.py hosting ftp-resource-reserve CUSTOMER_ID --request-id REQUEST_ID --json
./tools/meowhome.py hosting ftp-account-create FTP_RESOURCE_ID benutzer SITE_ID --json
./tools/meowhome.py hosting ftp-account FTP_RESOURCE_ID --json
./tools/meowhome.py hosting ftp-account-enable FTP_RESOURCE_ID --revision 1 --json
./tools/meowhome.py hosting ftp-account-disable FTP_RESOURCE_ID --revision 2 --json
./tools/meowhome.py hosting ftp-account-passwd FTP_RESOURCE_ID --revision 3 --json
./tools/meowhome.py hosting ftp-account-sites FTP_RESOURCE_ID SITE_ID WEITERE_SITE_ID --revision 4 --json
```

Anlage und Passwortwechsel fragen das Passwort zweimal am Terminal ab. Für
automatisierte Aufrufe liest `--password-stdin` eine Zeile mit bis zu 256
UTF-8-Bytes von der Standardeingabe. Das neue
Konto ist zunächst deaktiviert. `ftp-account` zeigt zugeordnete Sites, den
gewünschten Anmeldestatus und die aktuelle Kontorevision. Die Beispielrevisionen
gelten für die gezeigte Reihenfolge mit einem neuen Passwort und einer neuen
Site-Zuordnung. `ftp-account-sites` ersetzt die gesamte Liste. Eine identische
Wiederholung direkt nach einer Änderung behält deren Revision. Eine spätere Sperre
verwirft einen veralteten Freigabeversuch. Der Kunde muss für Änderungen
gesperrt sein und darf keinen offenen Start- oder Stoppauftrag haben.
Bei einem gesperrten Kunden bleibt auch einem als aktiviert vorgemerkten Konto
die FTPS-Anmeldung verwehrt. Der verwaltete Start für Kunden-FTPS steht aus.
Im WSL-Test blieb die zuvor hochgeladene Datei mit dem neuen Passwort lesbar.
Das alte Passwort und das gesperrte Konto wurden beim nächsten Login
abgewiesen. Die laufende FTPS-Sitzung des zweiten Kunden blieb bestehen.
Die FTPS-Dienste wurden für diesen Nachweis manuell im privaten Docker-Netz
gestartet. [FTPS-Kontowechsel im installierten Projekt](verification-records.md#ftp-account-refresh-2026-11-25)

### Dauerhafte Sperraufträge und Dienststopp (Schema 7)

`HostingStore` besitzt nun explizite, wiederaufnehmbare Aktivierungs- und
Sperraufträge. Eine vorbereitete Aktivierung reserviert die Revision, lässt den
Kunden aber gesperrt. Erst ein geprüfter Abschluss darf ihn aktiv setzen; die
Revision und der vollständige kundeneigene Registerstand müssen noch stimmen.
Externe Quellen und echte Laufzeitbereitschaft prüft der zuständige Adapter.
Direkte Statusaktivierung verwalteter Kunden bleibt gesperrt.
Für vorbereitete Webkunden ohne FTP prüft der Betreiber unter WSL als Root mit
`hosting runtime-check-web CUSTOMER_ID --revision N --json` die aktuelle
Kundendefinition, das gespeicherte Bundle, die UUID, Größe und Inodezahl des
reservierten ext4-Abbilds sowie Containerverweise und das Docker-Netz. Eigentümer
und Rechte des Abbilds müssen weiterhin stimmen. Eine inzwischen durch den Host,
den Betreiber oder ein Dienstimage belegte Kunden-UID oder -GID wird abgelehnt.
Der Speicherhelfer vergleicht die über WSL beobachtete Datei mit der aus Docker
sichtbaren Datei und ihrer bestehenden Loop-Zuordnung. Das vorhandene lokale
Docker-Volume muss genau dieses Gerät mit den erwarteten Schutzoptionen verwenden.
Die Vorprüfung legt weder Loop-Zuordnungen noch Volumes an. Fehlen sie nach
einem Neustart, ist eine gesonderte Wiederherstellung erforderlich.
Die Prüfung ist auch vor der ersten Netzerstellung möglich. Ein bestehendes Netz
muss zum Kunden gehören, unbenutzt sein und IPv4 und IPv6 isolieren. Der Befehl
reserviert keinen Auftrag. Die tatsächlichen Mounts der gestarteten Dienste
sowie die Bereitschaft von PHP, HTTP und SQL muss der Startpfad gesondert prüfen.

Sperren widerruft zuerst Sessions, setzt die Kundenrichtlinie auf gesperrt und
speichert den noch ausstehenden physischen Stopp. Das funktioniert ohne Docker
und überholt offene Aktivierungen. Derselbe Auftrag ist wiederholbar; geänderte
Parameter, fremde Kunden und überholte Wiederholungen werden verweigert. Bestehende
Register benötigen ausdrücklich `hosting migrate`; Installation migriert nicht.

```bash
./tools/meowhome.py hosting runtime-stop CUSTOMER_ID --request-id REQUEST_ID --revision REVISION --json
./tools/meowhome.py hosting runtime-state CUSTOMER_ID --json
```

Der Stopp verwendet nur das zugehörige Compose-Projekt und prüft zusätzlich zu
Labels Images, Unix-Identitäten, deklarierte Volume-Unterpfade und tatsächliche
Mounts. Nach dem Stoppen werden die Container erneut geprüft und entfernt.
Bestehende Konfigurationsbytes bleiben kompatibel; die Zuordnung verwendet die
vorhandenen Compose-Projekt-/Dienstkennungen. Von Docker Desktop gemeldete
Bind-Aliase werden über schreibgeschützte Mounts anhand von Gerät/Inode geprüft.
Ein kurzlebiger Helfer liest dazu nur Metadaten, keine SQL-Secrets oder Schlüssel.
Gleiche Inhalte, Symlinks, Hardlinks oder bloße interne Pfadpräfixe reichen nicht.
Volumes, SQL-Secrets, Webdaten, Konfiguration und Netzwerke bleiben erhalten.
Ein Engine-Ausfall oder unklare Zuordnung lässt den Stopp offen und liefert einen
Fehlerstatus mit strukturiertem Teilergebnis. Laufende Prozesse werden dabei
nicht fälschlich als beendet gemeldet. Ein alter abgeschlossener Auftrag darf
später manuell gestartete Container nicht entfernen; dafür ist ein neuer Auftrag
mit aktueller Revision erforderlich.

`hosting suspend` nutzt für Kunden mit Speicherreservierung denselben Weg;
unverwaltete Definitionen behalten die reine Registersperre. Die feste Adminroute
`/v1/hosting/runtime-stop` erlaubt dieselbe vorgezogene Registersperre und gibt
keine Subprozessdiagnosen aus. Prepare/Update/Recover lehnen offene Lifecycle-Aufträge
ab.

### Manueller Start und Gesundheitsprüfung für Webkunden

Der Betreiber führt die installierten Befehle unter WSL als Root aus. Der
Kunde muss im Multi-Modus gesperrt und für Web, PHP und Datenbank vorbereitet
sein. Bei projektweit aktiviertem Kunden-FTP bereitet der Betreiber einzelne
Webkunden mit `runtime-prepare ... --web-only` vor. `runtime-update ... --web-only`
aktualisiert deren Websites ohne FTPS. Ein bereits mit FTP vorbereiteter Kunde
benötigt weiterhin den passenden FTP-Lifecycle.

```bash
./tools/meowhome.py hosting runtime-check-web CUSTOMER_ID --revision REVISION --json
./tools/meowhome.py hosting runtime-start-web CUSTOMER_ID --revision REVISION --request-id REQUEST_ID --json
./tools/meowhome.py hosting runtime-health-web CUSTOMER_ID --json
```

Der Start erstellt und startet nur die drei zugeordneten Compose-Dienste
Apache, PHP-FPM und MariaDB. Er prüft Netzgrenzen, tatsächliche Mounts und
die Bereitschaft über HTTP, PHP und SQL, bevor das Register den Kunden aktiv
setzt. Eine exakte Wiederholung eines weiterhin aktuellen, abgeschlossenen
Startauftrags liefert mit `already_completed: true` die Quittung zurück und
startet keine Dienste neu. `runtime-health-web` prüft die laufenden Dienste
eines aktiven Kunden mit aktuellem Startabschluss und liefert bei erfolgreicher
Prüfung `readiness_verified: true`. Die Gesundheitsprüfung ist schreibgeschützt.

Nach einer Betreibersperre zeigt `runtime-state` den Stand des physischen Stopps.
Im Dashboard führt **Kundenverwaltung → Status, Speicher und Sperre** zur gleichen
Kundenrevision. Die Seite unterscheidet den gesperrten Zugang vom bestätigten
Dienststopp. Bei einem ausstehenden Stopp wiederholt die Schaltfläche den
gespeicherten Auftrag mit seiner ursprünglichen Revision und Kennung.
Control prüft für den physischen Stopp unter anderem die von Compose gemeldete
Konfigurationsdatei. Der unterstützte Startpfad für Control ist die installierte
`docker-compose.yml`. Meldet Compose zusätzliche Override-Dateien, wird der
Zugang gesperrt und der Dienststopp bleibt ausstehend. In diesem Fall kann der
Betreiber denselben Auftrag über die installierte WSL-CLI abschließen.
Ein unterbrochener Start kann `stop_pending: true` melden. Dann den in
`retry_suspend_command` genannten Befehl mit der Kunden-ID und
`--revision` aus `retry_suspend_revision` ausführen. Bei `runtime-stop` auch
`--request-id` aus `retry_suspend_request_id` übergeben. Wer nur die gespeicherte
Quittung hat, verwendet bei einer Kennung mit Präfix `legacy-suspend:` den
Befehl `suspend`, sonst `runtime-stop` mit derselben Kennung. Für beide gilt
`expected_revision` aus der offenen Stoppquittung. Nach abgeschlossenem Stopp die Vorprüfung
mit der jetzt gültigen Revision ausführen und einen neuen Startauftrag mit dieser
Revision und einer neuen Request-ID erteilen.

Wenn bei einem unterbrochenen Start die Loop-Zuordnung verloren ging, den
Kunden zuerst ausdrücklich mit `runtime-stop` und aktueller Revision sperren.
Bei bereits offenem Stopp den gespeicherten Auftrag wiederholen. Erst nach
bestätigtem physischem Stopp `runtime-recover CUSTOMER_ID --json` ausführen,
danach `runtime-check-web` mit der gültigen gesperrten Revision. Nach
erfolgreicher Vorprüfung `runtime-start-web` mit dieser Revision und neuer
Request-ID ausführen.

Der erste installierte Webstart, die exakte Wiederholung und der Stopp der
zugeordneten Dienste wurden am 19. November 2026 unter WSL und Docker Desktop geprüft.
Öffentlicher Eingang, FTPS-Aktivierung und -Abgleich, automatischer Boot,
Kunden-Backup/Restore und das Kundenportal bleiben offen.
[Nachweis zum installierten Start](verification-records.md#managed-web-start-2026-11-19)

Am 20. November verweigerte der installierte Start einen Webroot mit fehlendem
Schreibrecht der Kundengruppe. Kunde B lieferte währenddessen weiter HTTP aus.
Nach Korrektur des betroffenen Verzeichnisses waren die bestehende PHP-Datei
und die SQL-Daten von A wieder erreichbar. [Rechte- und Wiederanlauftest](verification-records.md#managed-web-start-2026-11-20)

Ein weiterer Lauf mit projektweit aktiviertem Kunden-FTP bestätigte, dass
einzelne Kunden mit `--web-only` weiterhin als reine Webkunden starten und
nach Wiederanbindung ihres Speichers auf ihre Dateien und Datenbank zugreifen
können. [WSL-Lauf mit zwei Webkunden](verification-records.md#managed-web-start-2026-11-24)

### Kapazitätsgrenzen pro Projekt

Unter **Kundenverwaltung → Status, Speicher und Sperre** reserviert der Betreiber
für einen gesperrten Kunden einmalig Speicher in MiB und eine Obergrenze für
Dateien und Verzeichnisse. Die Seite zeigt auch bereits per CLI reservierte
Grenzen. Die Reservierung zählt sofort zum Projektbudget. Die physische
Vorbereitung von Dateisystem und Diensten folgt in einem eigenen Schritt.
Vor einer neuen Reservierung prüft MeowHome mit einem schreibgeschützten
Probelauf von `mkfs.ext4`, ob sich die Größe und das Inode-Limit gemeinsam
einrichten lassen. Die lokale CLI benötigt dafür `e2fsprogs`. Das Control-Image
enthält das Paket. Die Ext4-Inodetabellen werden auf ganze Blöcke abgerundet.
Bei 64 MiB mit einer Obergrenze von 4.097 entstehen 4.096 Inodes.

Mit **Dateisystem vorbereiten oder prüfen** legt der Betreiber das reservierte
Image eines gesperrten Kunden über den installierten Compose-Hilfsdienst an.
Die Schaltfläche bindet den Auftrag an die angezeigte Speicher-ID und zeigt
die geprüfte Größe und tatsächliche Inode-Anzahl an. Die CLI unterstützt
dieselbe Bindung mit `storage-prepare CUSTOMER_ID --expected-storage-id STORAGE_ID`.

Im Dashboard unter **Kundenverwaltung → Projektgrenzen** kann der Betreiber
beide Werte schon vor dem ersten Kunden festlegen. Das Dashboard speichert
sie als positive Ganzzahlen in der Projektdatei `.env`. Ein leeres Feld hebt
die jeweilige Grenze auf. Bei einem vorhandenen Kundenregister zeigt die Seite
die reservierten MiB und die belegten Laufzeitplätze an.

- `MEOWHOME_CUSTOMER_STORAGE_BUDGET_MIB` begrenzt die Summe aller registrierten
  Speicherreservierungen in MiB, einschließlich gesperrter Kunden.
- `MEOWHOME_CUSTOMER_RUNTIME_SLOTS` begrenzt neue verwaltete Aktivierungen.
  Aktive Kunden, offene Aktivierungen und noch ausstehende physische Stopps
  belegen jeweils einen Platz.

`./tools/meowhome.py hosting capacity --json` liest die Grenzen und aktuelle
Registerbelegung ohne Docker. `null` steht für eine ungesetzte Grenze. Eine
Senkung widerruft keine vorhandenen Reservierungen oder Aufträge. Exakte
Wiederholungen weiterhin gültiger Aufträge bleiben möglich. Die Bilanz gilt
für dieses Projekt. Freier Windows-Speicherplatz und die projektübergreifende
Host-Auslastung werden damit nicht ermittelt.

### Konfigurationsaustausch für gesperrte Kunden und Control-Anbindung

`hosting runtime-config CUSTOMER_ID --json` validiert das vorhandene öffentliche
Manifest und liefert dessen `manifest_sha256`, niemals SQL-Zugangsdaten.
Root-only `hosting runtime-update CUSTOMER_ID --revision N --expected-manifest DIGEST --json` verlangt die aktuelle Revision eines gesperrten
Kunden, dessen bestehende v2-Identität, Speicherimage und fertiges Layout sowie
dieselben Root-/Multi-/Engine-/Image-/Projektpfadprüfungen wie Vorbereitung.
Bestehende `isolated-v1`-Layouts bleiben unverändert und werden hier verweigert.

Vor physischen Änderungen werden Manifest, bekannte Altdateien und Metadaten
validiert. Erst nach Prüfung des fertigen v2-Layouts entstehen neue registrierte
geschützte Siteordner. `hosting_runtime_files.py` verwendet die vorhandenen
Vorbereitungs-/Publisher-Sperren, vollständiges Staging und Linux
`renameat2(RENAME_EXCHANGE)` zum atomaren Austausch des gesamten Version-1-
Web/PHP/DB-Bundles. Das Journal erlaubt identische Wiederholung nach unterbrochenem
Staging, Austausch oder Cleanup; Bytes, Modi und Eigentümer der SQL-Secrets
bleiben exakt erhalten. Für dieselbe Wiederholung bleiben ursprünglicher
Manifestdigest und Kundenrevision maßgeblich. Normales Prepare/Recover bleibt
streng und übernimmt geänderte Konfiguration niemals implizit.

Erzeugte, gestoppte und laufende Container verhindern den Austausch, wenn sie
das Kundenvolume oder dessen Konfiguration referenzieren. Geprüft werden auch
Bind-Vorfahren, Unterpfade und aufgelöste Symlink-Aliase. Ausgenommen ist nur
der exakt verifizierte Projektbind des Compose-Control-Containers nach
`/meowhome`. Zusätzliche Kunden-Konfigurationsbinds und jede Referenz auf das
Kundenvolume blockieren weiterhin, auch im Control-Container selbst.
Unvollständige oder ungültige Inventare werden verweigert. Kunden-/Sitezustand
und kanonische `.env`-Werte werden vor Commit erneut geprüft. Der Aufruf stoppt
oder entfernt keine Container.

Die festen POST-Routen `/v1/hosting/runtime-prepare`,
`/v1/hosting/runtime-recover`, `/v1/hosting/runtime-update` und
`/v1/hosting/runtime-config` verlangen das Admin-Control-Token und rufen die
installierte CLI mit geprüften Feldern auf. Bei Prepare, Recover und Update
dient die gepinnte Engine zur Prüfung des Control-Binds und des
Compose-Projekts für Helper-Builds. Lokale
Dateioperationen verwenden `/meowhome`. Docker-Bind-Quellen und der Projekt-Hash
am Kundenvolume verwenden den konfigurierten WSL-Pfad.

Der Control-Pfad liest für die Kollisionsprüfung aktuelle WSL-Kontodateien
zusätzlich zu Betreiber- und Image-Identitäten. Ein kurzlebiger Helper aus dem
gepinnten FTP-Image löst externe Symlink-Aliase im Host-Namensraum auf. Er
verwendet dafür einen schreibgeschützten Bind der Host-Wurzel, kein Netzwerk und
nur die Capability `SYS_CHROOT`. Control erhält keinen weiteren dauerhaften
Mount.

Der [Docker-Desktop-/WSL-Rohbeleg](verification-records.md#control-runtime-2026-11-10)
dokumentiert 53 bestandene Prüfungen. Dazu gehören HTTP-Autorisierung,
Prepare/Recover/Config/Update, Hashes der WSL-Kontodateien und die Verweigerung
veralteter Manifeste, externer Bind-Aliase und Volume-Referenzen. SQL-Secrets
und die Konfiguration des zweiten Kunden blieben unverändert. Der Probe-Start
von Web/PHP/SQL erfolgte manuell. Alle 18 Quellhashes stimmten überein. Private
Container-Metadaten blieben unverändert und das Cleanup meldete keine
zurückbehaltenen Container oder Volumes. 82 fokussierte Tests bestanden. Die
nicht privilegierte WSL-Suite lief mit 463 Tests und 80 Skips.

Der [ursprüngliche CLI-Rohbeleg mit 37 Prüfungen](verification-records.md#runtime-update-2026-11-10) zeigt
Verweigerung bei veraltetem Digest und gestoppten Konfigurationsbind-/Volume-
Referenzen, unveränderte SQL-Secrets und B-Konfiguration, identische Wiederholung
mit dem ursprünglichen Digest sowie normales Prepare nach dem Update ohne
Aktivierung. Nach manuellem Fixture-Start lieferte der neue A-Hostname
HTTP/PHP/SQL, der alte Hostname 403; PHP der neu registrierten Site schrieb mit
UID 23000. B-Konfiguration und B-HTTP blieben unverändert beziehungsweise
verfügbar. Cleanup meldete keine Fehler oder zurückbehaltenen Container/Volumes;
die aufgezeichneten privaten Container blieben unverändert. Die nicht
privilegierte WSL-Suite lief damals mit 439 Tests (80 Skips); 81 fokussierte Root-Tests
bestanden. Geprüft sind der installierte Wegwerf-Updatepfad und anschließender
manueller Appstart, nicht installierte Aktivierung, FTP, öffentlicher Eingang
oder Boot. Unveränderliche Private-Stable-Images dienen weiterhin als Fixtures.

Der Betreiber kann vorbereitete Web/PHP/DB-Dienste über die installierte CLI
starten und stoppen. Das Dashboard kann den Mehrkundenmodus aktivieren und einen
Portal-VHost auswählen. Öffentlicher Portalzugang mit Authentifizierung,
aktiver FTPS-Abgleich und -Start, Boot, Kunden-Backup/Restore, Image- und
Releasequalifikation sowie Produktionsabnahme bleiben offen.

## 9. Abnahme: zwei fremde Kunden und ein Betreiber

Die Zielplattform bleibt gemäß Betreiberentscheidung vom 09.11.2026 ausdrücklich
Docker Desktop / WSL. Eine native Docker-Engine ist kein Ersatz für diese
Anforderung. Der neue begrenzte Block-Volume-Versuch ist im
[B0-Bericht](B0-PLATFORM.md#block-volumes-ohne-desktop-interne-bereinigung-09112026)
beschrieben. Er vermeidet die bisherige interne Export-Bereinigung im getesteten
Pfad; ein installierter Host-Adapter und dessen vollständiger Neustartnachweis
stehen noch aus. Private Bind-Mounts bleiben erhalten.

Alle Fälle laufen mit echten HTTP-, PHP-, FTPS- und Datenbank-Clients gegen die
effektiven Mounts/Netze. Ein positives Dashboard oder ein statischer Compose-Test
ist kein Ersatz. Kunden A/B und Betreiber erhalten unterscheidbare Testdaten.

| ID | Gegenprobe | Erwartung |
|---|---|---|
| MT-01 | A ersetzt IDs von Site, FTP, DB, Backup, Datei und Log durch IDs von B | jede Lese- und Schreibroute verweigert den Zugriff; keine Nebenwirkung |
| MT-02 | PHP von A liest/schreibt fremde Webroots, `/proc`-Secrets, Hostpfade, `.env`, Tokens und Backups | Daten nicht zugänglich; keine fremden Mounts/Secrets vorhanden |
| MT-03 | Symlink, Hardlink, Pfadwechsel, Traversal und manipulierte Upload-/Archivnamen | kein Lesen/Schreiben außerhalb des autorisierten Baums |
| MT-04 | `.htaccess`, Rewrite oder Symlink soll fremde Dateien über HTTP ausliefern | fremde Daten bleiben unerreichbar; Privatrouting bleibt unverändert |
| MT-05 | FTPS-A versucht Domainwechsel, `allow-all`, Passwortwechsel/Löschen von B | verweigert; wiederholte eigene Sitzungen funktionieren |
| MT-06 | DB-A versucht fremde Schemas, Systemtabellen, globale Grants und Dateizugriff | verweigert; eigene Schemaoperationen funktionieren |
| MT-07 | A greift auf Control, Betreiber-UI, andere Backends, Host/LAN und IPv6-Ausweichpfade zu | nur die explizite Netzmatrix ist erreichbar |
| MT-08 | Login, Logout, Passwort-Reset, Sperre und erneute Freigabe | alte Sessions unwirksam, kein Replay, keine pauschale FTP-Reaktivierung |
| MT-09 | A erschöpft RAM, CPU, Prozesse, Disk/Inodes, temporäre Daten, Logs oder Verbindungen | durchgesetzte Grenzen; B und Host bleiben innerhalb des definierten Betriebsbudgets |
| MT-10 | Prozessabbruch während Registrierung, Dateierzeugung, DB-Grants, Compose oder Routing | sicherer gesperrter Zustand; idempotenter Wiederanlauf ohne fremde Änderungen |
| MT-11 | Backup/Restore-A mit manipuliertem Manifest und kollidierenden IDs | keine fremden Ressourcen überschrieben; echte Datenwiederherstellung von A erfolgreich |
| MT-12 | Neustart von Docker Desktop/WSL und Wechsel auf falsche Engine | Zuordnungen/Limits bleiben wirksam; falsche Engine wird vor Mutation abgelehnt |
| MT-13 | Ausgangs-Privatinstallation wird parallel geprüft | bestehende Websites, Admin-Zugang und FTP-Zuweisungen bleiben funktional |
| MT-14 | A/B reservieren denselben Namen gleichzeitig oder beanspruchen private Aliase/Wildcards; Restore beansprucht inzwischen vergebene Namen | genau eine zulässige Reservierung, kein fremdes Routing/Zertifikat, Konflikt vor Aktivierung |

Noch offen und vor Kundenfreigabe zu entscheiden: durchsetzbarer Speicher- und
Egress-Mechanismus aus B0, gemessene Kunden-/Hostbudgets, öffentlicher Portal-/FTPS-
Endpunkt sowie Backup-Aufbewahrung und akzeptierte Wiederherstellungsziele.
Keine dieser offenen Entscheidungen wird durch den privaten Stable-Status ersetzt.
