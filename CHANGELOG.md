# Changelog

## v2.9.7-dev.1 — Unreleased development

- Unreleased development after the frozen Private Stable 2.9.6.
- [WSL acceptance on 3 December 2026](docs/verification-records.md#unified-hosting-2026-12-03)
  covers the installer, dashboard, permissions and private recovery.
- The customer dashboard can set project storage and runtime slot limits before
  the first customer and shows usage from the same registry as the CLI.
- Operators can reserve an individual customer's storage size and inode limit
  from the dashboard and prepare its filesystem there. Exact retries reuse
  the existing reservation and preserve files on a prepared image.
  MeowHome verifies that ext4 can enforce both limits before reserving space.
  [Two-customer dashboard acceptance](docs/verification-records.md#customer-dashboard-2026-12-05)
- Operators can suspend a customer from the dashboard, inspect the last
  confirmed shutdown or retry a pending stop initiated by the dashboard or CLI.
- The local installer accepts `--start`, prints the configured dashboard
  address and starts in single mode with optional public DNS and TLS settings.
  The admin dashboard can configure Cloudflare issuance, manage customers and
  reserve their site names. Health offers per-service actions and a read-only
  review of private FTP access and webroot ownership.
- When a target already contains an override, the installer gives newly created
  configuration, FTP, state and web directories to the operator. Bind paths
  preserve literal dollar signs and spaces during installation and recovery.
- The access review identifies missing directory permissions for the configured
  PHP/FTP identity even when ownership matches. It flags extended access ACLs
  for inspection when evaluating group or other permissions. FTP diagnostics
  also open the correct database when the installation path contains a literal
  `#`, `?` or percent sign.
- Control addresses services in its own Compose project. FTP apply, private
  database dump and restore identify their container through the same project's
  Compose service, including when a container has a custom name.
- Private restore keeps the destination's Compose project name and checks its
  existing containers before stopping services. Recovery into a second project
  on the same engine preserves the running source and its newer database rows.
- Database accounts created in the dashboard receive a verified grant for the
  selected schema, including literal underscores in its name. The dashboard
  lists older wildcard grants separately. Operators can generate and save the
  new password in their browser before submitting the form.
- Setup checks changed database credentials against the existing MariaDB before
  saving them, or verifies a fresh installation with an empty database directory.
  Compose and the installed credential readers preserve literal password characters.
- Private FTP account creation, apply and restore now preserve existing webroot
  ownership and permissions, including the setgid bit. Each new path component
  gets the configured owner and group and mode 2775. Existing homes with
  different metadata produce a diagnostic pointing to the explicit repair.
  The release checks require a complete Linux suite with real Docker
  integrations and a separate unprivileged run. The [WSL acceptance record](docs/verification-records.md#private-ftp-permissions-2026-11-27)
  covers PHP and FTPS editing the same files on fresh installation, after
  private permission repair and after recovery.
- Fresh installations write the generated admin password directly to the
  owner-only project `.env`. Installer output points the operator to that
  file. Installation rejects root UID or GID before creating the project.
  Upgrades preserve quoted and commented operator IDs, including legacy FTP
  settings, and use the same IDs for the control-token files.
  The installer preserves existing Compose settings written with whitespace
  and multiline values. Customer runtime preparation, web startup and
  `doctor` accept quoted operator IDs with trailing comments.
- Private backups created by root now honor quoted operator IDs and hand a
  newly created backup directory to the same owner. The installer prepares
  that directory before Compose starts. Backup and restore pass the configured
  MariaDB password by environment variable. Restore validates quoted FTPS
  settings and relocates the project path in staging while preserving
  unrelated multiline configuration.
  The private archive contains a consistent SQLite snapshot of the FTP
  accounts, including committed changes in WAL mode. Restore also handles
  older archives containing a separate SQLite journal.
  The [WSL recovery test](docs/verification-records.md#private-backup-recovery-2026-11-26)
  recovered a database row into a fresh MariaDB and checked archive access as
  the configured WSL operator.
- Added operator commands to reserve a customer's FTP resource, create a
  disabled login for its sites, inspect or replace its site assignments, rotate
  its password and enable or disable logins. Changes use the account revision
  and require a suspended customer on
  the pinned multi-mode installation. The [operator guide](docs/MULTITENANCY.md#ftp-konto-einem-kunden-zuordnen)
  includes the installed commands. An [FTPS client test](docs/verification-records.md#ftp-account-refresh-2026-11-25)
  covered a password change, site reassignment, disabling an account and a
  second customer's uninterrupted connection.
- The multi-mode admin dashboard lists FTP accounts by customer, including
  site names, desired login state, revision and unused reservations. The
  installed CLI exposes that view through `hosting ftp-accounts CUSTOMER_ID`.
- The operator can reserve an FTP resource, create its login, change the
  password and enable or disable the desired login from the same dashboard.
  Each account change checks ownership while the selected customer is suspended.
  Operators can replace the site assignments of a suspended customer's FTP
  account in the dashboard. The CLI checks the selected customer and the
  displayed account revision before updating the assignments.
- The private FTP and VHost tools handle quoted project user and group IDs
  with trailing comments in `.env`. The installed account CLI checks file
  ownership and mode when creating the project's credential database.
- `hosting ftp-endpoint-check` reports which assigned customer FTPS ports
  overlap configured or effective Docker TCP bindings, including fixed
  mappings on stopped containers.
- Fresh private installs set the seed webroot permissions explicitly. With a
  restrictive installer umask, a [WSL HTTP test](docs/verification-records.md#private-install-permissions-2026-11-24)
  verified static files, PHP-FPM and owner writes. A [private FTPS round trip](docs/verification-records.md#private-ftp-permissions-2026-11-24)
  verified that FTP, PHP and the WSL operator could edit the same file.
  The explicit private repair
  preserves file executability, ACL restrictions on named principals and mount
  boundaries. It requires configured non-root user and group IDs.
- Added per-customer FTPS port assignments and explicit migration to schema 8.
  The local operator CLI checks collisions with private services and other
  customer assignments. Inactive FTP preparation and update use the desired
  passive range. Recovery retains the applied range. The [installed CLI test](docs/verification-records.md#ftp-installed-2026-11-20)
  covered distinct assignments, overlap refusal, release and recovery.
  Private Compose port publishing and vsftpd use matching defaults when a
  passive range is absent or blank. The [FTPS transfer test](docs/verification-records.md#ftp-bundle-2026-11-24)
  verified uploads, downloads, account revocation and access for the unaffected
  customer using manually started services.
  An [installed FTP run under umask 077](docs/verification-records.md#ftp-installed-2026-11-24)
  verified that a conflicting private port prevents updating the customer's
  bundle and that suspended accounts cannot log in over TLS.
- Added optional project limits in `.env` for reserved storage
  (`MEOWHOME_CUSTOMER_STORAGE_BUDGET_MIB`) and managed runtime slots
  (`MEOWHOME_CUSTOMER_RUNTIME_SLOTS`). Omitted or blank values preserve prior
  defaults. Active runtimes, pending activations and pending physical shutdowns
  occupy a slot. Exact retries of current requests survive cap reductions.
  `hosting capacity --json` reports project limits and registry usage without
  Docker. Windows disk headroom and host-wide load are outside this accounting.
- Added installed `hosting runtime-start-web` for a prepared web-only customer.
  The scoped start verifies Apache, PHP-FPM and MariaDB before activating
  customer policy. Exact retry returns the current receipt without restarting
  services. The local `hosting runtime-health-web` command checks current
  readiness. After an operator suspension completes, issue a fresh start with
  the current suspended revision and a new request ID. FTPS activation,
  automatic boot, customer backup and public ingress remain pending.
  The [installed WSL/Docker Desktop start test](docs/verification-records.md#managed-web-start-2026-11-19)
  passed on 2026-11-19. The [follow-up permissions test](docs/verification-records.md#managed-web-start-2026-11-20)
  verified that a missing group write bit prevents startup for the affected
  site and that correcting it restores access to its existing PHP and SQL data.
- Added a read-only installed `hosting runtime-check-web` command for a suspended
  web-only customer. It compares the prepared bundle with current definitions
  and checks the ext4 image geometry, Docker network ownership, isolation
  settings and references. It verifies the existing loop association and local
  volume declaration without mounting a customer volume or starting services.
  The [installed two-customer test](docs/verification-records.md#web-preflight-2026-11-18)
  passed 32 checks and records the separate missing/wrong-attachment cases.
- Ordinary private backup and restore now refuse customer registry or runtime
  state before touching Docker. This also covers registry-only installations,
  where restoring an old session database could undo revocation.
- The admin dashboard can enable local multi mode after the operator confirms
  the selected Docker Desktop engine. The installed CLI verifies the pin and
  writes the two policy settings under the shared `.env` lock. The dashboard
  can also save or clear a future customer portal VHost in `.env`.
  The selection is checked against the current generated VHosts and does not
  change routing or enable customer logins. A [fresh UI container test](docs/verification-records.md#portal-selection-2026-11-18)
  verified save, reload, clear and unchanged WSL file ownership, mode and inode.
  The [fresh dashboard installation test](docs/verification-records.md#dashboard-hosting-mode-2026-11-20)
  exercised engine confirmation and portal selection through the browser.
- Added explicit schema-7 managed lifecycle intents and policy-first suspension.
  `hosting runtime-stop` and managed `hosting suspend` stop and remove verified
  customer services through a scoped Compose project, preserving storage and
  configuration. Engine failure retains pending shutdown and a structured partial
  result. `runtime-state` reads that intent without Docker. The fixed admin stop
  route uses the same CLI. The [71-check Docker Desktop probe](docs/verification-records.md#managed-stop-2026-11-18)
  covered retries, foreign mount references, unchanged B and cleanup.
- Added opt-in installed inactive FTP preparation, explicit web-to-FTP bundle
  upgrade and generation-checked update through the existing CLI/control path.
  Existing credentials come from the selected project's read-only FTP snapshot;
  suspended customers receive no logins or site mounts. Current certificates
  are validated before preparation/update. Recovery follows the recorded bundle
  version, preserving auth and certificate bytes regardless of the global toggle.
  Fresh reference checks precede each physical step. Activation, public ports,
  renewal, boot, customer backup and dashboard/portal integration remain pending.
  The [48-check installed FTP probe](docs/verification-records.md#ftp-installed-2026-11-11)
  passed on Docker Desktop/WSL; 136 focused root tests passed. Pending replacement
  intents are checked before creating sites or changing FTP state, including
  interrupted web-to-FTP upgrades.
- Unified FTPS certificate snapshot validation for the private PEM builder and
  future customer callers. It publishes the bytes actually validated and keeps
  certificate reads within the selected Let's Encrypt lineage. Endpoint callers
  can require trusted hostname/SAN/time/server-purpose validation. Restore uses
  the current validator, including when an archive contains older tooling.
  Public endpoint activation and renewal reconciliation remain pending.
- Extended the existing protected bundle publisher with strict FTP files and
  generation metadata. Version-1 bundles remain compatible; the same atomic
  replacement preserves SQL secrets through FTP upgrades and refuses downgrades
  that would remove FTP. Composition checks the shared volume and completed auth
  identity/digest. A [79-check disposable probe](docs/verification-records.md#ftp-bundle-2026-11-11)
  starts from published Compose files and verifies FTP updates, credential
  revocation and continued operation of the second customer.
- Customer FTP snapshots now read the existing database without initialization,
  migration or permission changes, retaining committed WAL visibility and
  rejecting missing/incomplete schemas before runtime projection.
- Added fixed admin-only control POST routes for inactive runtime preparation,
  recovery, configuration inspection and replacement through the installed CLI.
  The pinned engine verifies the control mount and Compose project. The configured
  WSL path supplies daemon binds and volume identity. Fresh host account checks
  and an ephemeral read-only host path resolver preserve collision and bind alias
  checks from control. Only the exact verified management bind is exempt from the
  update guard. Customer configuration and volume references still block it.
  The [disposable Docker Desktop / WSL probe](docs/verification-records.md#control-runtime-2026-11-10)
  passed 53 checks, including HTTP authorization and external bind alias refusal.
  Dashboard integration, the customer HTTP portal and its authentication
  integration, application activation, boot and customer
  backup/restore remain open.
- Added validated `hosting runtime-config` manifest metadata and explicit offline
  `hosting runtime-update` for existing suspended-v2 web/PHP/DB bundles. Revision/
  digest preconditions, complete container-reference guards, journaled atomic
  Linux directory exchange and exact SQL-secret preservation support retries.
  The original 37-check installed CLI probe verified blocked references and stale
  digests, exact retries, updated and new site HTTP/PHP, and unchanged B.
- Added offline inspection and generation-checked refresh to the internal FTP
  state helper. Atomic Linux directory exchange and request-bound intent support
  exact retries while preserving initial state, vsftpd configuration and web
  data. The [70-check Docker Desktop / WSL probe](docs/verification-records.md#ftp-refresh-2026-11-11)
  verified real FTPS credential changes and isolation. No containers or volumes
  remained, and private-container metadata stayed unchanged. Active auth
  reconciliation, activation/boot, public TLS and customer backup/restore remain
  open.
- Added an internal v2 FTP projection through the existing runtime/shared-auth
  owners and a packaged fixed initializer for quota-contained derived `/etc`
  state. Selected protected site views, read-only root, bounded tmpfs and eight
  explicit server capabilities preserve the existing FTP entrypoint contract.
  A 54-check disposable probe covers actual FTPS/PHP interoperability, scoped
  views, isolated restart and read-only state verification; public TLS is untested.
- Added schema 6 with immutable `isolated-v1`/`isolated-v2` profiles, preserving
  existing v1 reservations and layouts. New inactive CLI preparations use v2:
  root-owned web/site entries permit customer content writes while preventing
  site-root replacement. Recovery verifies site entries without repair. A
  27-check installed preparation/recovery probe starts no application services;
  a separate 27-check disposable probe verifies actual v2 HTTP/PHP/SQL writes
  and bounded isolation using installed prepared bundles.
  Lifecycle/backup/admission/public acceptance remain open.
- Added explicit inactive `hosting runtime-recover` for verified existing customer
  storage after loop renumbering. Only unreferenced, exactly owned volume metadata
  can be rebound; existing identity, bundle, secrets and ready layout are required.
  Automatic boot, application recovery and customer backup/restore remain pending.
- Added inactive customer FTP resource/site bindings in the existing FTP database,
  with private-command guards and shared authentication rendering. Private FTPS
  regression passes; customer FTP service activation and public ingress remain pending.
- Added installed root-only inactive `hosting runtime-prepare`: explicit image/
  engine checks, collision preflight, protected atomic config/secrets and verified
  customer layout. No app containers start. Ordinary restore refuses prepared
  customer trees until dedicated recovery exists; private backup is unchanged.
- Added an internal pure renderer for isolated Apache/PHP/Unix-socket SQL
  configuration. A disposable two-customer probe checks role-scoped mounts,
  identities, `.htaccess` and bounded network separation using existing immutable
  fixture images; no installed caller or activation path was added.
- Added internal verified filesystem layout initialization with durable identity/
  ready markers and validation-only retries. Disposable root evidence checks
  actual ownership/modes and refused identity rebinding; no CLI/helper dispatch
  or customer activation was added.
- Added schema-5 immutable paired runtime UID/GID reservations to the hosting
  core. Trusted callers supply bounded ranges and collision observations; this
  internal API creates no accounts, changes no ownership and activates no service.
- Added schema-4 immutable customer storage reservations and packaged the internal
  ext4 adapter for bounded image preparation and verified loop attach/detach.
  CLI reservations create no images or services; disposable kernel evidence
  covers preparation retry/recovery and busy detach. Runtime provisioning,
  automatic startup and production acceptance remain pending.
- Added a default-off Compose storage helper and root-only `hosting storage-prepare`
  for reserved images on an explicitly pinned engine. The installed disposable
  probe verifies preparation and byte-identical retry; customer activation and
  automatic storage startup remain unavailable.
- Added an optional shared Docker engine identity pin for controlled runtime
  operations. CLI/control/FTP/backup/restore/warmup refuse mismatched engines;
  restore preserves an explicit destination pin. Legacy single mode remains
  compatible, and inactive logical customer definitions stay usable offline.
- Added a disposable Docker Desktop local block-volume probe covering byte/inode
  exhaustion, independent customer writes, changed loop-device mappings and clean
  release without Desktop-private export paths. This is not installed provisioning
  or customer production acceptance.
- Unified private VHost create/edit/alias/settings/delete transactions behind a
  fixed admin control operation. Shared hostname inventory and a cross-process
  lock protect revision checks, backups, publication, rollback and controlled
  Apache activation. The installer packages the same core for CLI, UI and control.
  Customer domain reservations now share this boundary; backend bindings remain pending.
- Added opt-in exact customer hostname reservations and revisioned update/release
  commands in the existing hosting core. Private aliases and wildcard conflicts
  share the same namespace lock and policy. Enabled domain management fails closed
  when its registry is missing or invalid. Schema 2 upgrades explicitly to 3 while
  retaining credentials/sessions; installation does not migrate or enable customers.
- Backups are built and verified in a private working directory, then published
  atomically without replacing an existing timestamp path. Full destinations no
  longer leave a partial archive in the public backup list or truncate a prior
  backup; format v2 and restore behavior are unchanged.
- Added disposable database, backup/restore and log-pressure probes. The pinned
  MariaDB 10.11.16 exits on disk exhaustion; tested containment/recovery does not
  establish graceful quota handling or customer production readiness.
- Added an isolated systemd/Compose lifecycle probe: mount identity checks,
  single-service recovery, rejected unbounded fallbacks and a fresh bind-view
  path to avoid stale Docker Desktop exports. This is not an installed host
  adapter or automatic Windows/WSL boot acceptance.
- Added an isolated Apache/FPM/MariaDB/FTPS integration probe with customer-local
  Unix sockets, restricted SQL users, Windows-host transfers and individually
  qualified TCP isolation controls. Fixed test relays remain experimental;
  customer provisioning and public endpoint acceptance are not implemented.
- The isolated FTPS fixture now uses a read-only root filesystem and finite
  system-state mounts. Real disk-full and scoped restart tests preserve the
  existing FTP entrypoint and validate transfers in the other customer scope.
- Added an inactive, opt-in customer ownership core with atomic SQLite schema
  initialization, revision checks and scoped, revocable session authorization.
  Local `hosting` commands prepare suspended definitions only. Installation
  preserves existing registry data and enables no customer login or backend.
- Added core password authentication, expiring single-use setup/reset, durable
  login throttling and session revocation on password changes. Schema 1 upgrades
  only through explicit `hosting migrate`; installation preserves it unchanged.
  Credential methods remain internal until a protected customer adapter exists.

## v2.9.6 — Private-use stabilization

- Fresh-install ownership follows the invoking WSL user, including sudo installs;
  incomplete packages fail before modifying the target. Existing data and `.env`
  values remain intact during upgrades.
- New installations generate separate database/UI secrets, bind FTP to localhost,
  and require opt-in for DNS/Certbot automation.
- FTP UID/GID mapping fails on collisions instead of silently starting with a
  different identity; domain assignment rejects symlink roots.
- Run FTP under Docker's init process: repeated FTPS sessions no longer crash
  the listener when it reaps orphaned session processes as PID 1.
- File-manager operations use directory descriptors and refuse symlink traversal
  and hard-linked write targets. New content uses the configured PHP/FTP identity.
- Restore preflights protected paths and FTPS material before stopping services;
  valid matching certificate/key pairs produce a private, atomically replaced PEM.
- Fresh-database restore waits for authenticated TCP readiness before SQL import.
- Upgrades no longer recreate example sites removed by the operator; audit events
  retain only actor/action/target/outcome and omit diagnostic details.
- Updated UI dependencies and migrated template calls to the current API, with
  authenticated real-route and CSRF regression coverage.
- Configurable control-service Docker socket for hosts with multiple engines.
- This is a private administrator release; untrusted customer isolation is pending.
- Verified in WSL on 2026-10-31: 144 regression tests (4 environment-dependent
  skips), all 13 installer tests as root, and separate real Docker FTPS/recovery
  tests. Live checks covered authenticated UI pages, CSRF rejection, file-manager
  writes shared with PHP, an HTTPS/PHP response, repeated FTPS sessions, and UI
  backup creation. Customer isolation is not included in this acceptance.

## v2.9.5 — Config and access diagnostics
- Safe preview/opt-in cleanup for obsolete FTP_ENABLED/FTP_HOST_UID/FTP_HOST_GID variables, preserving PUID/PGID, FTP identities, and credentials; private exact-byte backup.
- Read-only FTP scope and webroot owner review for deliberate access decisions.
- FTP all-domain and noncanonical webroot warnings remain visible until authorization/ownership is deliberately changed.
- Deliberately leaves existing UI administrator password unchanged.

## v2.9.4 — Sichere Apache VHost-Verwaltung

- Geführtes Erstellen und manuelle Diff-Vorschau für VHosts.
- Löschbestätigung mit Revisionsprüfung und Rückfall nach Apache-Test.
- Certbot, DNS und Benutzerdaten bleiben unverändert.
- Release-Abnahme: 109 lokale Unit-/Regressionstests, frischer Installer und Docker Compose erfolgreich;
  temporärer VHost über authentifizierte Live-UI erstellt und gelöscht; Bestands-VHosts unverändert.
- GitHub-basierte Git-Historie und CI-Test-Workflow im Release-Paket enthalten.
- Quellstand korrigiert: kein Docker-Client im UI-Image, Apache Directory-Listing deaktiviert,
  Installationsvorlage enthält notwendige Runtime-.gitignore.

## v2.9.3
- Read-only preview and guarded ServerAlias editing of custom Apache VHosts. Unrelated directives preserved.
- Existing DNS, certbot and Apache owners remain unchanged.

## v2.9.2
- Guided settings for unequivocally generated Apache VHosts: aliases, PHP-FPM, reverse-proxy target, and existing TLS certificate selection.
- Custom VHosts remain read-only here and editable through the Advanced VHost editor; conflict detection, revision checks and rollback protect changes.
- DNS updater and Certbot retain their existing automation/ownership, with no new DNS records or certificates created by the UI.
- Apache ServerAlias glob conflicts are distinguished from TLS SAN wildcard coverage.

## v2.9.1
- Domain/TLS health coverage, existing certificate auto-selection, read-only DNS overview, and bounded audit history.

## v2.9.0

- Added per-site hosting detail pages that combine hosting type, aliases, document root/reverse-proxy target, PHP detection, TLS status, and shortcuts without rewriting custom VHosts.
- Added a webroot-scoped File Manager for listing, UTF-8 text editing, uploads up to 8 MiB, directory creation, and non-recursive deletion. Control-side canonical path checks reject traversal, absolute paths, and symlink escapes.
- Added MariaDB user/grant inventory plus database-scoped user creation with a generated one-time password and explicit user removal. System users and raw SQL remain outside the browser API.
- Extended the private control adapter with fixed file and database-user capabilities only; no generic shell, exec, or arbitrary scheduled-command route was introduced.
- Kept DNS provider-neutral: no Cloudflare-specific DNS management semantics were added to the Core/UI.

## v2.8.0

- Reframed the local UI as a resource-oriented hosting control panel instead of a container/file-first interface.
- Added Websites & Domains inventory with structured provisioning for webroots and reverse proxies while preserving raw VHost editing for advanced cases.
- Added provider-neutral SSL/TLS inventory with certificate expiry visibility and existing Certbot renewal flow.
- Added MariaDB database inventory plus narrowly scoped create/drop operations through the existing private control adapter; system schemas remain hidden/protected.
- Added Doctor-backed dashboard tasks, hosting KPIs, and clearer service/administration navigation.
- Resource inventories ignore Apache helper configs without `ServerName` and non-certificate entries under `letsencrypt/live`, keeping normal hosting views free of control-plane noise.
- Extended the control adapter only with fixed doctor, database, and webroot capabilities; no generic exec/shell route was introduced.

## v2.7.0
### Security
- Every state-changing Web UI route now requires a same-origin check plus a signed CSRF form token. UI responses also set `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, and `Cache-Control: no-store`.
- Fresh installs generate a random initial `MEOWHOME_UI_PASS` instead of shipping `admin`; existing installations are never silently re-keyed. The generated credential is printed once by the installer and remains stored only in the owner-only `.env`.
- `meowhome_ui` and `meowhome_certbot` no longer mount `/var/run/docker.sock`. Privileged Docker operations are isolated behind the non-published `meowhome_control` adapter on an internal Docker network.
- The control adapter exposes only fixed MeowHome operations; there is no generic shell/exec endpoint. UI and Certbot use separate secrets, and the Certbot credential is restricted to Apache reload only.
- State-changing UI operations append a secret-free JSONL audit trail to `state/control-audit.jsonl`.
- `doctor` detects direct UI/Certbot Docker-socket exposure, missing/weak control tokens, insecure historical `.env` backup modes, suspicious proxy overrides, and incomplete SPF reconciliation configuration.

### DNS / Apache hardening
- SPF rewriting is opt-in and declarative. When enabled, `SPF_TEMPLATE_<zone>` defines the complete desired SPF record and `{PUBLIC_IP}` is reconciled to the current address; historical IP mechanisms are no longer appended indefinitely.
- Apache disables directory listing by default with `Options -Indexes +FollowSymLinks` while preserving `.htaccess` compatibility for existing applications. No global CSP is imposed.

### Architecture
- The UI remains an adapter over existing Core owners. The private control service delegates to Compose, `tools/meowhome.py`, `meowftp.py`, backup tooling, Certbot, and Apache rather than creating parallel configuration state.
- Control secrets live under `control/` with mode `0600`; the directory is `0700`. They are generated on install/upgrade and excluded from Git.

### Verified
- Security regression suite covers CSRF on all POST routes/forms, control-route restrictions, split UI/Certbot credentials, socket isolation, safe fresh-install credentials, DNS/SPF guards, secret permission diagnostics, and upgrade preservation.

## v2.6.2
### Fixed
- Apache VHost control-plane ownership is now canonicalized to `PUID:PGID`; the UI repairs historical `root:root` active `.conf` drift before VHost operations without touching webroots or database data.
- VHost files use mode `0664` consistently, including rollback paths.
- The official Cloudflare Authenticated Origin Pull CA is shipped as the managed snippet `apache/snippets/cloudflare-origin-pull-ca.pem`, so opt-in AOP VHosts have a deterministic CA path.
- VHost saves preflight managed `SSLCACertificateFile` dependencies and report a precise missing-asset error instead of relying on a generic Apache rollback.
- `doctor` reports Apache control-plane ownership drift and missing referenced AOP CA assets.
- Added `./tools/meowhome.py repair-control-plane` for an explicit Core-owned repair path.

## v2.6.1
### Fixed
- WSL/Docker startup warmup no longer treats `docker info` exit status as sufficient readiness evidence. It requires an actual Docker server version plus a fresh bind-mount probe of the installed MeowHome project.
- After readiness is proven, warmup recreates the Compose services with `up -d --force-recreate --no-build` instead of merely restarting existing containers, preventing stale Docker Desktop WSL bind-mount mirrors from surviving the boot race.
- The readiness window is extended to 180 seconds and fails closed without touching containers if Docker Desktop WSL integration never becomes healthy.

### Verified
- Live Windows 11 / WSL2 recovery reproduced the race: FTP and StreamGuide restart loops, stale Apache certificate mount, and a file-bind mirror created as a directory. After restoring Docker Desktop's user-distro proxy and recreating affected containers, FTP and PHP were `Up`, StreamGuide was `healthy`, Apache retained both `meowhome_default` and `streamguide_proxy`, and public HTTPS returned HTTP 200.

## v2.6.0
### Added
- Declarative external reverse-proxy network support via `MEOWHOME_WEB_EXTERNAL_NETWORKS`; Apache network membership is rendered into the Compose model instead of relying on one-time `docker network connect`.
- `doctor` validates external network names and, at runtime, verifies that `meowhome_apache` is actually attached to every configured external network.
- Recovery guidance now treats Docker Desktop/WSL bind-mount integration failure separately from real Unix permission drift.

### Security / Hardening
- Documents Cloudflare Authenticated Origin Pulls as the preferred opt-in origin-authentication path. Enforcement is intentionally not enabled automatically because Cloudflare-side AOP must be configured and verified first.

## v2.5.2
### Fixed
- Backup control-plane cards now support the intended 5/7-column split. The shared 12-column grid defines `col-5`/`col-7` and collapses them correctly on narrow screens, preventing the Backup page from shrinking both cards into single grid tracks.
- README/release documentation was reconciled with the 2.5 Core-First behavior: direct WSL bind mounts, canonical backup tooling, UI configuration keys, current container names, and authoritative CHANGELOG linkage.

## v2.5.1
### Fixed
- FTPS data-channel compatibility: generated `vsftpd.conf` now sets `require_ssl_reuse=NO`. This keeps TLS mandatory for login and data transfers while avoiding vsftpd `522` failures with clients that cannot reuse the control-channel TLS session (confirmed with Windows `curl.exe`).

### Verified
- Live upgrade validation confirmed FTPS login, directory listing, upload to a WSL bind-mounted domain, and resulting host ownership matching the configured `PUID:PGID` with mode `664`.

## v2.5.0
### Added
- FTP access modes now support one domain, multiple selected domains, or all domains per virtual user. Single-domain users land directly in that domain; multi-domain users see only their assigned domain folders.
- Multi-domain isolation uses a generated Compose override with bind mounts to the existing WSL `htdocs/` folders; no Docker named volumes, ACL/FUSE layer, or copied web data are introduced.
- Published HTTP, HTTPS, phpMyAdmin, and FTP control ports/bind addresses are first-class `.env` settings and editable from the Setup UI.
- The Web UI is modernized into a consistent control plane for services, setup, FTP/domain access, VHosts, backups, health, and logs.
- `MEOWHOME_HOST_PROJECT_DIR` records the absolute WSL installation path so Compose actions launched from inside the UI container still bind the real host files.

### Changed
- FTP UI consumes structured JSON from `meowftp.py` instead of parsing CLI text, keeping SQLite/CLI/UI on one core contract.
- Existing FTP SQLite databases are migrated additively; legacy `home_rel` users remain valid.
- Installer upgrades best-effort migrate hard-coded published ports from older managed Compose files into the new `.env` keys before replacing the managed Compose definition.
- Installer and restore rebind location-specific host-path metadata to the actual target directory; installed backup/restore tools derive their default project from their own location rather than `$HOME`, fixing `sudo` accidentally targeting `/root/meowhome`.
- UI-created config/VHost files and root-run backup archives are handed back to the canonical `PUID:PGID` owner.

### Safety
- Existing `.env`, VHosts, certificates, databases, `htdocs`, and FTP identities remain user/runtime-owned and are not replaced during upgrade.
- Installer upgrades no longer run recursive permission hardening implicitly; ownership repair remains an explicit operator action after `doctor`/inspection.
- Custom `docker-compose.override.yml` files are never overwritten by FTP multi-domain generation.
- UI stack actions deliberately exclude the UI container itself to avoid self-recreate races.

## v2.4.2
### Fixed
- Ownership-related `.env` readers now consistently use the last assignment, matching the effective dotenv value instead of allowing duplicate `PUID`/`PGID` lines to make FTP, backup/restore, FTPS PEM generation, or permission hardening disagree.
- Installer upgrades collapse duplicate `PUID`/`PGID` entries while preserving the last configured value.

### Improved
- `meowhome.py doctor` reports duplicate `.env` keys, stale generated FTP user state, enabled all-domain FTP users, and top-level webroot ownership drift without modifying permissions.

## v2.4.1
### Fixed
- Upgrade migration preserves legacy `FTP_HOST_UID`/`FTP_HOST_GID` as canonical `PUID`/`PGID` when an existing `.env` predates those keys, preventing ownership changes for existing FTP/web bind mounts.

## v2.4.0
### Added
- Core-first operational contract documented in `ARCHITECTURE.md` and `AGENTS.md`
- Stdlib-only `tools/meowhome.py` CLI with `schema`, `status`, `doctor`, `up`, targeted `restart`, and `logs`; diagnostics include sensitive-file permission checks
- Automated regression tests and GitHub Actions verification

### Fixed
- Backup includes the canonical FTP user database (`ftp/users.sqlite`) while excluding generated `ftp/data/` state and raw MariaDB files; generated archives are owner-only (`0600` via `umask 077`)
- Restore is overlay-only, supports empty disaster-recovery targets, preserves web content when `htdocs` was not backed up, validates tar paths, and rebuilds FTP auth state after restore
- Installer upgrades no longer overwrite existing example webroot/VHost files or mutate running containers
- Fresh installs use the invoking host UID/GID for `PUID`/`PGID`; legacy FTP UID/GID keys are no longer emitted
- Fresh `.env` files, UI-created `.env` backups, FTP user SQLite state, and backup archives use owner-only permissions for sensitive data
- FTP validation is consistent between CLI/UI, stale auth files are removed on apply, and an empty active-user set produces an empty auth DB instead of leaving old users active
- UI FTP password creation no longer exposes plaintext passwords in process arguments; `openssl passwd` also receives plaintext via stdin
- Setup UI applies changed UI login credentials immediately instead of attempting to recreate its own container
- DNS updater only commits state after all requested changes succeed and selects the SPF TXT record instead of an arbitrary TXT record
- Certbot retries failed initial issuance instead of falling into renew-only loops and includes the Docker CLI required to reload Apache after certificate changes
- Apache receives only the `WIN_HOST_IP` variable required by shipped reverse-proxy templates instead of the entire `.env`
- The shipped HTTP example VHost now routes `.php` through PHP-FPM instead of potentially serving PHP source as a static file before TLS is configured

### Improved
- Compose lifecycle handling prefers Compose v2 with compatibility fallback where appropriate; the Web UI ships Compose v2 from the official Docker CLI image
- Permissions repair has one canonical implementation and preserves existing file executable bits
- FTPS PEM creation validates its domain input and can use `FTP_CERT_DOMAIN` from `.env`
- FTP hostname resolution no longer interpolates configuration values into embedded Python source
- SQLite connections in the FTP tool are explicitly closed after each operation

## v2.3.3
### Added
- VHost delete action in the Web UI (`/vhosts`) with per-file delete button and confirmation prompt

### Fixed
- Certbot startup loop when multiple Let's Encrypt accounts exist but `LE_ACCOUNT` is not set
- Certbot now auto-selects the account from existing renewal configs when this is unambiguous

### Improved
- Installer output now clearly explains when `LE_ACCOUNT` is required and where to find account IDs

## v2.3.2
### Fixed
- Certbot non-interactive account selection now works reliably when multiple Let's Encrypt accounts exist
- Prevented startup failure with `Please choose an account` by supporting explicit account selection

## v2.3.1
### Fixed
- FTP `home_rel` validation adjusted to correctly accept legitimate relative paths
- Prevention of false positives in `home_rel` validation (e.g. naive `..` detection)
- Edge cases where valid FTP paths were rejected by overly strict checks

### Improved
- `meowftp` refactored and aligned with Web UI logic
- Shared validation and behavior between CLI and UI
- More robust input validation without impacting existing UI functionality

### Added
- Dark mode for MeowHome Web UI
- Guided setup flow in the Web UI
  - Full `.env` configuration via browser
  - Reduced need for manual file editing
  - Suitable for first-time installations

### Security
- FTP path validation remains strict against:
  - Path traversal
  - Absolute paths
  - Escaping the intended FTP root


## v2.3.0
- NEW: Local Web UI (MeowHome UI) as a central control panel
- NEW: Dashboard with container status and lifecycle controls
- NEW: Health check page for Docker and all MeowHome services
- NEW: Web-based FTP user management (powered by existing meowftp.py)
- NEW: Web-based Apache VHost editor with config test and safe rollback
- NEW: Full backup system (UI-triggered)
  - Includes all MariaDB databases
  - Includes MariaDB system database (users, privileges, grants)
  - Includes Apache config, FTP user DB, certificates, .env
  - Optional inclusion of htdocs/
- NEW: Dedicated restore script (CLI-only for safety)
- IMPROVED: FTP apply logic hardened against container restart race conditions
- IMPROVED: UI auto-refresh handling after long-running actions


### Version 2.2.0
- FIX: FTP write permissions caused by UID/GID mismatch (FTP guest user mapped to host UID/GID)
- FIX: Avoid bind-mount ownership corruption (no recursive `chown -R` inside containers)
- CHANGE: PHP-FPM runs as host user (`PUID:PGID`), Apache remains root (required for `/var/run/apache2` and ports 80/443)
- NEW: Optional Certbot / DNS updater via `.env` toggles:
  - `CERTBOT_ENABLED=true|false`
  - `DNS_UPDATER_ENABLED=true|false`
- NEW: Select ACME challenge mode via `.env`:
  - `ACME_CHALLENGE=dns` (Cloudflare DNS-01, wildcard)
  - `ACME_CHALLENGE=http` (HTTP-01 fallback, port 80 required, no wildcard)


### Changed
- FTP guest user mapped to host UID/GID
- Apache runs as root, PHP-FPM as host user
- FTP umask set to 002
- 
## v2.1.0
- Added optional warmup restart workaround for WSL2 + Docker startup race conditions
- Documented optional cron @reboot setup and removal
- README improvements and clarifications

## v2.0,0
- Initial public release
