# MeowHome architecture

Private Stable 2.9.6 is frozen at tag `v2.9.6-private-stable` and commit
`768b6fe76e01d0bbfbf2b983c022c4427776c492`.
See the [freeze record](docs/releases/v2.9.6-private-stable.md) for artifacts and
verification boundaries. The separate [multi-customer design](docs/MULTITENANCY.md)
elaborates the next stage; its proposed target behavior is not current runtime behavior.
Development 2.9.7-dev.1 now includes the opt-in B1 ownership core described below;
the private 2.9.6 installation has not been migrated or enabled for customers.

## Core-first contract

MeowHome is split into a small operational core and replaceable adapters.

The **core contract** is the installed project layout, `.env` configuration, Compose service names, persistent-data boundaries, and the `tools/meowhome.py` control interface. Web UI, FTP tooling, backup/restore, DNS and certificate automation are adapters around that contract; they must not invent incompatible state or lifecycle rules.

### Stable runtime contract

- Runtime project root: `${MEOWHOME_PROJECT_DIR}` (inside the privileged control adapter this is `/meowhome`; the UI receives only the specific bind mounts it manages)
- Host project root: `.env:MEOWHOME_HOST_PROJECT_DIR` (absolute WSL path, installer/restore managed)
- Configuration: `.env`
- Orchestration: `docker-compose.yml`
- Web content: `htdocs/`
- Database persistence: `db/`
- Certificates: `letsencrypt/`
- DNS/runtime state: `state/`
- FTP source of truth: `ftp/users.sqlite`
- Generated FTP domain-view orchestration: `docker-compose.override.yml` (only when a user has multiple assigned domains)
- Operational interface: `tools/meowhome.py`

Container names and Compose service names are compatibility contracts because tools and the UI address them directly.

The installer owns shipped tooling, container definitions, snippets, and templates. Files under `htdocs/` and existing files under `apache/vhosts/` are user-owned runtime content: examples are seeded only in a clean installation. Upgrades must neither overwrite existing content nor recreate examples that the operator removed.

## Ownership

| Concern | Source of truth | Consumers |
|---|---|---|
| Configuration | `.env` | Compose, UI, certbot, DNS updater, FTP |
| Host bind-mount location | `MEOWHOME_HOST_PROJECT_DIR` | Compose, control-adapter Compose operations, FTP domain-view override |
| Selected Docker engine identity | `.env:MEOWHOME_ENGINE_ID`, validated by `tools/runtime_engine.py` | CLI runtime operations, control, FTP, backup/restore, warmup |
| Service lifecycle | Compose | CLI, private control adapter, UI, warmup |
| External reverse-proxy networks | `.env:MEOWHOME_WEB_EXTERNAL_NETWORKS` rendered into Compose | Apache, `doctor` |
| FTP identities + domain assignments | `ftp/users.sqlite` | `meowftp.py`, UI, vsftpd generated DB |
| Apache vhosts | `apache/vhosts/*.conf`; shared `tools/vhost_names.py` and `tools/vhost_transactions.py` policy | Apache, UI preview, control adapter, CLI activation |
| Web content | `htdocs/` | Apache, PHP, FTP |
| Certificates | `letsencrypt/` | Apache, certbot, FTPS builder |
| Backup format | `tools/backup/{backup,restore}.sh` + manifest | CLI/UI operator |
| Health/diagnostics | `tools/meowhome.py status/doctor` | humans and agents |
| Privileged Docker operations | `meowhome_control` fixed operation adapter | UI, Certbot |
| Browser mutation protection | UI same-origin + signed CSRF token | all UI POST forms/routes |
| Control-plane audit trail | `state/control-audit.jsonl` | operator diagnostics |
| Customer definitions and session/resource policy (development, opt-in) | `tools/hosting.py` + `state/hosting.sqlite` | local `meowhome.py hosting` commands; future authenticated adapters |

The entire `ftp/data/` directory is generated runtime state. Authentication files such as `users.db`, `users.txt`, and `users.d/*` are rebuilt from `ftp/users.sqlite` by `meowftp.py apply`; `vsftpd.conf` is rebuilt by the FTP container entrypoint. A MeowHome-marked `docker-compose.override.yml` is also generated only when an FTP user needs an isolated view containing multiple assigned domains. It bind-mounts the existing WSL `htdocs/<domain>` directories into that user view; it never copies web data and is not a second source of truth. A pre-existing custom override is never overwritten.

`MEOWHOME_HOST_PROJECT_DIR` is location metadata rather than a user-tunable hosting setting. The installer always binds it to the actual installation directory, and restore rebinds it to the restore destination. This lets Compose run either from the host shell or from the UI container while the Docker daemon always receives the real WSL bind-mount paths. Build contexts stay relative to the mounted runtime; persistent data remains direct WSL bind-mounted data, not Docker named volumes.


## Privilege boundary

### Docker engine selection

Development tooling accepts an explicit `.env:MEOWHOME_ENGINE_ID` pin. A regular,
readable `.env` is required. A blank pin retains legacy private behavior without
a Docker lookup; a configured pin must match `docker info` on the caller's engine
before controlled runtime operations. Missing/unavailable/mismatched engines and
ambiguous policy settings refuse the operation. The installer never discovers or
sets the pin. `MEOWHOME_HOSTING_MODE` defaults to `single`; `multi` requires a pin
but does **not** enable a customer runtime or portal in this development version.

The shared check protects CLI lifecycle/repair, control POST operations, FTP
management (including its currently schema-writing list), backup/restore and
warmup before their runtime changes. Doctor checks the pin; `--no-runtime`
validates policy syntax only. Direct operator Docker commands remain outside this
guard. This prevents accidental engine selection, not a hostile host administrator.

Inactive B1 definitions and credential/session policy remain independent of Docker
availability. They do not touch backends, and logical suspension/revocation must
remain possible during an engine outage. Future provisioning must check the pin
before backend changes; a logical registry mutation does not authorize runtime use.

Restore validates the current destination policy before changes and the staged
archive policy before stopping services. An explicitly configured destination pin
is retained as machine-specific metadata; otherwise the incoming pin must match.
Moving a pinned backup to another engine therefore requires preparing the target
pin explicitly. The current validator is retained separately from archive files
throughout the restore. Private legacy backups with no pin remain supported.
Restore also retains the destination's effective Compose project name. Before
stopping services it checks existing containers with that name against the
destination directory. It renders the incoming Compose configuration with retained
target overrides and refuses fixed container names already occupied outside the target.
The [development verification record](docs/verification-records.md#engine-policy-2026-11-09)
records the HTTP/CLI boundaries, stubbed Docker limits and regression results.

### Private-use release and customer isolation

Version 2.9.6 retains one trusted administrator and a shared PHP/FTP Unix identity.
`.env` owns `PUID:PGID`; virtual FTP usernames are authentication/access scopes,
not separate Unix users. The installer establishes ownership only for a new
installation; upgrades preserve existing webroots. New file-manager content uses
the configured identity, directories 2775 and files 0664. Symlink paths are not
editable through the file manager.

On the development branch the private FTP tool uses the same identity and mode
2775 for every directory it creates for a path-based FTP home. Adding an
account, applying its configuration and restoring a backup preserve the owner,
group and access mode of existing directories. The explicit permission repair
command remains available for private webroots that need correction.

Untrusted multi-customer hosting remains a subsequent architecture migration.
Before enabling customer access it needs one canonical customer/resource ownership
model, authenticated customer authorization on every operation, separate PHP
execution identities and mounts/networks, scoped FTP and database privileges,
resource limits, and tenant-scoped backup/recovery. Shared-UID FTP chroot alone
does not establish this boundary. Existing sites stay in the administrator's
private scope until an explicit migration; customer endpoints must not be enabled
on the current shared runtime.

### Development ownership core (B1 foundation)

`assets/tools/hosting.py` is shipped as `tools/hosting.py`. The operator can
initialize its owner-only SQLite store with `meowhome.py hosting init` or by
submitting the first customer through the multi-mode admin dashboard. Installation,
upgrades and reads never infer customers or resource ownership from private data.
The local CLI can initialize/migrate/list/create suspended customer definitions,
suspend one with its expected revision, explicitly reserve/update/release
site hostnames, and reserve/read immutable customer storage definitions.
The dashboard and local CLI use `runtime_engine.py` to read the hosting mode and
to pin the confirmed Docker Desktop engine when enabling multi mode. The two
admin-only mode endpoints expose that fixed operation and its status. The customer
page uses the same store as the CLI for customer creation, hostname reservation,
revision-checked edits and explicit schema migration. The
runtime owner separately starts prepared web-only customers. Portal publication
and credential issuance have separate lifecycles.

The library owns customer/principal identity, logical resource reservations and
session authorization. Resource IDs are new opaque identities, not claims over
existing FTP accounts, paths or database users. Storage definitions now bind one
immutable image identity and geometry to each customer; runtime UID/GID reservations
are internal policy only. Physical allocation, service limits and runtime
activation remain separate from this policy owner. Existing FTP authentication stays in
`ftp/users.sqlite`; private administrator authentication is unchanged.

New stores use schema version 8, published atomically and exclusively. Explicit
`hosting migrate` adds the desired FTPS endpoint table to schema 7. Existing
customers start without an assignment. Earlier migrations add lifecycle intents
to schema 6 and widen the schema-5 runtime profile constraint while preserving
every existing reservation field. It adds an empty runtime identity table to version 4,
storage definitions to version 3 and hostname reservations
to version 2 without changing credentials, sessions, IDs or revisions.
Version 1 additionally gains credential
state and revokes its old sessions once, preserving customer/resource IDs.
Installation and ordinary reads never migrate; foreign/future databases are refused.
Sessions store token hashes, expiry and revocation
generations. `customer_operation(token, action, resource_id)` resolves current
ownership and policy while holding the namespace lock followed by a SQLite write
transaction through the guarded operation. Suspension waits for an admitted operation; future requests
are denied. Callers must keep the side effect inside that context. It does not
make an external FTP/Docker/file mutation atomic or validate additional IDs/paths.
Callbacks must not invoke operator VHost/lifecycle/registry transactions, including
over HTTP: these are separate, non-nestable operations. This inactive foundation
serializes guarded callbacks; it does not establish customer runtime throughput.

That context is the resource authorization boundary. Management methods,
including principal creation, password-setup issuance and direct session issuance,
are trusted operator/issuer interfaces. Credential entrypoints stay in the same
core: single-use setup/reset, password authentication and password change with
current-session and current-password verification. Resets and changes revoke
prior sessions. Password hashes use fixed scrypt parameters; setup tokens are
stored only as hashes. No HTTP adapter exposes these methods.

Login and password-change attempts share persisted per-login budgets for known
principals; invented names create no buckets and cannot consume another account's
budget.
The KDF runs under the SQLite write transaction, bounding parallel hashing to one
per store. An HTTP adapter still needs a bounded request queue, TLS, secure cookies,
CSRF/origin checks and safe audit integration. Customer backup/session recovery
and the B0 operational gates remain prerequisites for customer deployment.

### Development hostname reservations (introduced in schema 3)

`hosting.py` owns `site_domains` in the existing registry, referencing immutable
site resource/customer IDs. Exact hostnames are normalized by `vhost_names.py`;
private `.conf` files remain canonical for private names. The shared inventory
combines both sources. All private previews and guarded mutation/activation paths
check it; there is no second parser or copied private hostname table.

Operator methods `create_site`, `set_site_domains` and `release_site_domains`
acquire the VHost namespace lock before the SQLite transaction. They compare all
customer claims and private names/aliases/globs, then commit names and resource
revision together. Updates require the expected revision; normalized no-ops keep
it unchanged. Failed creation leaves no resource row. Suspension never releases
names. A site accepts 1–100 input names, deduplicated after normalization; wildcard
delegation is unsupported. Release is a separate explicit command. These are
reservations, not domain-ownership verification, DNS/certificate changes or routing.

`.env:MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1` is required for reservation mutations
and makes the registry mandatory for controlled private activation. Preserve that
setting with the registry: a missing, unreadable, invalid or unmigrated store
causes refusal. With the default 0 and no registry, private-only behavior remains.
An existing registry is always checked, even with 0; disabling the setting does
not release its claims. `doctor` reports unavailable domain state without creating
or migrating it. The installer preserves existing `.env` and database bytes and
packages the same hosting core into UI/control images. No live deployment or
untrusted customer interface is enabled by these commands.

### Inactive customer FTP bindings

The hosting registry owns a customer's desired FTPS control port and passive
range. A local operator may change or clear the assignment using its own
revision while the customer is suspended and has no pending lifecycle operation.
Clearing an assignment retains its revision. The registry checks other
customer assignments in the same transaction and reads the private port
settings from the project `.env`. Prepare and update recheck the assignment
and apply its passive range to the inactive service. Recovery uses the passive
range recorded in the published bundle. The operator's `ftp-endpoint-check`
compares the assignment with configured and effective TCP port bindings from
the pinned engine, including explicit mappings on stopped containers. Actual
publication must still bind the ports and handle conflicts at that time.

`ftp/users.sqlite` remains the FTP credential owner. Additive
`user_resource_bindings` and `user_sites` link accounts to HostingStore resource/
site IDs; HostingStore remains canonical for immutable customer ownership.
The derived `private_users` view excludes bound accounts from private listing,
apply and doctor/access-review projections. Private mutation commands reject
bound usernames before prompts/path side effects and recheck under the write
transaction. Legacy databases remain supported by the diagnostic projection.

The installed operator CLI creates disabled accounts. Retrying creation with
the same binding preserves the password. Password rotation, replacing the
site list, and enabling or disabling the account use its revision under a
suspended-customer registry lock. Each effective change commits its data and
new revision together in the selected project's FTP database. The operator's
read command returns the username, resource ID, site IDs, login state and
revision. Internal credential queries validate every binding,
including other customers, and fail closed on dangling/cross-customer sites.
They use an existing SQLite read transaction with `mode=ro` and `query_only`,
including committed WAL records. They never initialize or migrate the database
or change its ownership/mode. Missing or incomplete databases are refused;
initialization and migration remain explicit write-owner operations.
`get_resource` is a trusted operator query, not customer authorization.
The pure shared auth renderer serves private apply and the disposable FTPS
fixture; the fixture does not execute live private apply.

The [FTP evidence](docs/verification-records.md#ftp-bindings-2026-11-10) covers inactive
bindings and private-account regression with an existing immutable FTP fixture
image. That binding step introduced no customer CLI/public mutation, FTP runtime
provisioning, activation or session revocation. The later projection and installed
inactive preparation are described below; activation, ingress, lifecycle, quiescent restore, full admission and
portal integration remain pending. No fresh
release image or private installation upgrade is implied.

### Internal isolated runtime renderer

`hosting_runtime.render_runtime` is a pure internal projection of customer,
runtime identity, storage, canonical site records and explicit immutable image
IDs into Compose/configuration data. The installed preparation flow publishes its
output. Web startup and the current health check re-render it for comparison.
The caller verifies engine, layout and identity ownership/collisions and publishes
protected configs/secrets.

The renderer scopes service/volume/network names by customer, mounts only role
subpaths and uses the paired runtime UID/GID. Apache has one customer-local
internal network; PHP and SQL have no network. FPM and SQL communicate through
Unix sockets; the SQL app credential is separated from the root credential.
No ports are published and restart is disabled. Apache preserves `.htaccess`
support. Read-only roots, capability removal and finite service/log/tmp budgets
are configuration boundaries, not host-budget acceptance.

The [25-check disposable evidence](docs/verification-records.md#runtime-render-2026-11-10)
uses existing immutable Private Stable images solely as fixtures. FTP, TLS/public
ingress, automatic startup, backup, the full network matrix and fresh release
images remain unverified. The private installation was not upgraded.

### Internal customer FTP projection and derived state

`hosting_runtime.render_ftp_runtime` reuses canonical runtime validation and the
shared `meowftp.render_auth` owner. Customer account records include the canonical
customer ID; cross-customer or invalid site bindings are refused. Only enabled
accounts of an active customer are projected. Disabled accounts and suspended
customers receive no login entries/site mounts; this is a deny-all projection,
not live session revocation.

Only protected `isolated-v2` site roots selected by each account are mounted into
its single-site or multi-site view. The FTP service receives no database/socket
mount, global project mount or `.env`. It uses an internal network with no
published ports, read-only root filesystem, bounded tmpfs/resources and the
existing pinned FTP image/entrypoint. Its root server is configured and tested with eight
explicit capabilities: `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`,
`SYS_CHROOT`, `NET_BIND_SERVICE`, `AUDIT_WRITE`. The existing entrypoint still
owns UID/GID mapping, PAM and vsftpd setup; customer file writes use the reserved
identity. This privileged FTP service is a separate boundary from unprivileged
PHP/SQL, not permission to grant these capabilities to customer code.

Packaged `tools/ftp/runtime_state.py` implements fixed derived-state initialization
inside the pristine pinned FTP image. The caller must verify engine/image/volume
identity and absence of container references. It snapshots the image's `/etc` into
root-private `ftp-etc/root` within the customer's quota filesystem, installs only
the shared renderer's auth, and atomically publishes an intent/staging/ready tree.
Exact retries validate image identity, UID/GID and authentication without
regenerating credentials; mismatched intent or auth is refused. Read-only
verification cannot initialize or repair state. Mutable `/etc` and FTP logs remain
inside the customer filesystem; hostname/resolver/hosts/certificate bind files
are read-only. `ftp/users.sqlite` remains the credential source.

The [54-check disposable receipt](docs/verification-records.md#ftp-runtime-2026-11-10)
adds real FTPS upload/download/delete, PHP/FTP file interoperability, single-site
and multi-site views, rejected disabled/foreign logins and a live B FTPS session
surviving an A-only FTP restart. Read-only state verification passed before
startup and, with A stopped, after its entrypoint/restart; the same credentials
and files worked after starting A again. B HTTP remained available. Actual
container observations confirm the tested mount/capability/read-only boundaries;
protocol logs did not contain the synthetic plaintext passwords. The receipt
reports no cleanup errors, retained containers/volumes or recorded private-container
changes. The non-root WSL suite ran 411 tests (60 skipped); 51 focused root tests
passed. Fixture TLS checks its CA chain with IP hostname verification disabled;
this is neither public TLS nor a host-reboot acceptance test.

The same helper inspects and refreshes derived authentication offline. It compares
the expected generation and atomically exchanges the vsftpd directory on Linux.
An exact retry resumes a torn request-bound intent or returns the committed
generation. Refresh preserves the image defaults, original initialization markers,
existing vsftpd configuration and web data. The caller must verify ownership of
the volume, the pinned engine and image, and the absence of all container references.

The [70-check Docker Desktop / WSL receipt](docs/verification-records.md#ftp-refresh-2026-11-11)
covers the disposable offline replacement and real FTPS credential changes. It
records 18 source hashes, no cleanup errors or retained containers/volumes,
and unchanged private-container metadata. Probe scratch files were retained.
The focused suite passed 57 tests. The full suite passed 474 with 87 skipped.
Seven refresh tests passed after fixing the independent review finding on torn
intent reservation.

`with_ftp_runtime` composes the existing web and FTP projections with a verified
auth-state generation. It requires the same storage volume and matching image,
UID/GID and auth digest. Authentication bytes stay outside the bundle. The existing
publisher accepts a strict version-2 manifest with flat `ftp-hosts`, `ftp-hostname`,
`ftp-resolv.conf` and root-private `ftp-vsftpd.pem` files plus generation metadata.
Version-1 bytes remain compatible. Both schemas use the same lock, staging,
atomic exchange and retry journal; upgrades preserve SQL secrets and a downgrade
that would discard managed FTP is refused. Certificate selection and invoking
the shared certificate validator remain the trusted caller's responsibility.
Publishing the host bundle and changing auth on
the customer filesystem are separate operations, not one atomic transaction.

`tools/ftp/tls.py` reads a bounded certificate/key snapshot from the selected
`letsencrypt` lineage, allowing regular imports or Certbot live/archive links.
The private PEM builder uses this same validator and publishes the bytes it
actually checked. Restore loads the current validator alongside its current
builder, never Python code from the staged archive. A caller supplying an endpoint
hostname also requires a DNS SAN, matching hostname, trusted chain, valid time
and TLS server purpose. It does not issue certificates or select a customer
endpoint. The private builder retains its prior certificate/key-match policy.
The root certificate/backup/installer suite passed 41 tests; the non-root full
suite passed 487 with 90 skipped, including real OpenSSL positive and negative
certificate checks. Certificate semantics follow the
[OpenSSL verification contract](https://docs.openssl.org/3.0/man1/openssl-verification-options/);
the source layout follows [Certbot's certificate store](https://eff-certbot.readthedocs.io/en/stable/using.html#where-are-my-certificates).

The [79-check disposable bundle receipt](docs/verification-records.md#ftp-bundle-2026-11-11)
uses installed library code to upgrade v1 bundles, starts manual fixtures from
the published Compose bytes, refreshes A's auth and replaces its v2 bundle while
B stays connected. SQL credentials and exact retries remain unchanged; new
credentials, revocation and site restrictions work over FTPS. All 18 recorded
source hashes matched, cleanup left no containers/volumes, and private-container
metadata was unchanged. Scratch files remain. The focused root suite passed 119
tests; the non-root suite passed 481 with 90 skipped. A fresh review identified
the initial probe's reconstructed-Compose evidence gap, fixed before this run.
That review could not finish after its usage limit; primary code review and the
corrected live run are complete. Public TLS and installed activation remain untested.

Installed `hosting runtime-prepare` and `runtime-update` now opt into inactive FTP
with `.env:MEOWHOME_CUSTOMER_FTP_ENABLED=1`. The operator supplies
`MEOWHOME_CUSTOMER_FTP_HOSTNAME`, `MEOWHOME_CUSTOMER_FTP_CERT_NAME` (an existing
Let’s Encrypt lineage), and `MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS` (canonical IPv4).
Fresh certificate validation precedes allocation or auth changes. The selected
installation's existing FTP database is read explicitly; this path never creates
or migrates it. Real suspended definitions produce empty auth and no site mounts,
including when their stored FTP accounts are enabled.

New preparation publishes only after owned storage/layout and FTP state are ready.
Adding FTP to a prepared web-only bundle requires explicit `runtime-update` and
an `isolated-v2` identity. Update checks the old bundle digest and uses the recorded
FTP generation for offline refresh before atomic bundle replacement. Exact retries
retain SQL secrets. Refusal can leave prepared derived state for the same retry;
there is no cross-filesystem transaction or automatic activation. Source snapshots
are rechecked, with the container inventory last before each physical step.

`runtime-recover` follows the recorded bundle version regardless of the global FTP
toggle: old web-only/isolated-v1 runtimes remain recoverable. FTP recovery only
verifies and inspects existing auth, preserving recorded certificate bytes and
passive configuration. Renewal or expiry must not block offline volume rebinding;
recovery does not certify public TLS or authorize service startup. Preparation and
update require current trusted certificate validation. The fixed helper has no
Docker socket/network, mounts only the owned FTP state subpath and read-only tools,
and receives authentication on stdin.

The [48-check installed FTP receipt](docs/verification-records.md#ftp-installed-2026-11-11)
exercises preparation, explicit upgrade/update, mixed-version recovery, exact
retries and real FTPS denial for suspended customers with enabled account records.
TLS verifies the synthetic CA and endpoint hostname. Actual service mounts contain
no customer site views. All 19 source hashes matched; cleanup retained no containers
or volumes and recorded private-container metadata was unchanged. The final
focused root suite passed 136 tests; the non-root suite ran 510 with 109 skipped.
Independent review found and closed pending
replacement ordering defects: v2 validates every candidate before physical steps;
a pending v1 upgrade requires an existing volume and read-only FTP inspection
before full candidate validation, site creation or writable auth operations.
This receipt does not cover activation or public ingress.

Installed activation/revocation, service lifecycle/boot, endpoint port allocation
and renewal reconciliation remain required. Customer backup/restore, admission
budgets and dashboard/portal integration also remain open, along with production
acceptance.

### Managed policy transitions and physical suspension (schema 7)

`HostingStore` owns durable managed activation/suspension intents. Activation
reserves a customer revision while policy remains suspended. The store issues
canonical customer, identity, storage and site records with an explicit prospective
status. Completion compares the reserved revision and the registry snapshot before
setting active. External-source digests bind the request. The installed web start
orchestrator validates those sources and physical readiness. Direct managed status
activation stays refused.

The installed `hosting runtime-check-web` command is a read-only pre-start check
for suspended web-only customers. Under the preparation lock it re-renders the
current definition, compares it with the protected bundle, reads the existing
ext4 superblock and checks the pinned Docker engine for container, mount and
network references. It rejects a runtime UID/GID that now collides with an
operator, host or image account. The observed backing file's device and inode
are bound into the digest, so replacing it with a same-UUID copy invalidates a
pending check. The installed storage helper can compare that same file identity
with an existing whole-file loop association. The observer uses a read-only
storage bind, an ephemeral device namespace and read/mknod access to loop devices;
it has no loop-control device, writable block-device access or mount capability.
The local Docker volume declaration must match the observed device, project,
resource identity and ext4 flags. A missing network is acceptable; an existing network must
be an empty Compose-owned internal bridge with isolated IPv4/IPv6 settings.
The command returns digests for later comparison, not a start authorization.
Effective service mounts and live HTTP/PHP/SQL readiness remain separate checks.

Suspension commits suspended policy, session-generation invalidation and pending
physical stop in one transaction, superseding pending activation. It works without
Docker. Exact requests retain their intent; changed inputs, cross-customer reuse,
superseded requests and replay after later transitions are refused. Installation
and reads do not migrate existing stores; `hosting migrate` is explicit.

`hosting_lifecycle.py` composes this policy with the existing preparation lock,
pinned engine and protected bundle. Services use a deterministic installation/customer
Compose project and its existing project/service labels; rendered bundle bytes
remain compatible with previous preparations. Shutdown also checks immutable images, Unix
identities, declared subpaths and effective mounts; labels alone cannot authorize
removal. Scoped Compose stops only the verified services, which are re-inspected
before removal. Volumes, images, configuration and networks remain. Completion
requires no remaining customer container or volume/configuration references.
Current certificate or FTP changes do not gate stopping the recorded runtime.

Docker Desktop may report bind sources as internal aliases. The existing preflight
module verifies these through a bounded helper with read-only inherited mounts
and a read-only expected configuration mount. It compares regular-file device/inode
identity, rejects symlinks/hardlinks and never reads certificate or SQL secret bytes.
The helper has no network, Docker socket or capabilities and runs isolated Python
without site initialization. Matching contents or a Desktop path prefix cannot
authorize removal. It uses Docker's documented
[read-only inherited mounts](https://docs.docker.com/reference/cli/docker/container/run/#mount-volumes-from-container---volumes-from).

Before declaring a runtime idle, a separate check compares opaque bind sources
from other containers with the customer's configuration files, directories and
ancestors. It mounts each source directly at a fixed path and never inherits
mounts from those containers. The pinned helper has no network and uses private,
recursively read-only binds. Its only added capability, `DAC_READ_SEARCH`, lets
it inspect file identities below operator-owned `0700` directories. The helper
reads metadata only; if it cannot prove the mapping, the operation is refused.
The project lock serializes MeowHome operations; an administrator running Docker
directly must not attach new mounts during a customer runtime change.

`hosting runtime-stop CUSTOMER_ID --request-id ID --revision N --json` returns
the durable policy and whether physical shutdown was observed. An unverified stop
has a nonzero exit code and a pending intent. A completed receipt with manually
recreated containers requires a new request; retrying the old receipt cannot stop
later work. `hosting runtime-state CUSTOMER_ID --json` reads the operation without
Docker. Ordinary `hosting suspend` converges on this path for managed storage and
retains policy-only behavior for unmanaged definitions. Prepare/update/recover
refuse pending lifecycle work.

The admin-only `/v1/hosting/runtime-stop` route invokes the same installed CLI.
This fixed operation permits the policy commit before its engine check and returns
the structured partial result without subprocess diagnostics. Other control mutations
retain their engine preflight. Compose project/file precedence and stopped-container
removal follow the [project scope](https://docs.docker.com/compose/how-tos/project-name/)
and [rm contract](https://docs.docker.com/reference/cli/docker/compose/rm/).

### Installed managed web start and health

The local root CLI `hosting runtime-start-web CUSTOMER_ID --revision N --request-id ID --json`
accepts prepared, suspended web-only customers in multi mode. The saved web-only
bundle determines eligibility even if the project also prepares FTPS for other
customers. It holds the preparation lock, binds the activation intent to the
registry and prepared bundle, and creates and starts only the scoped Apache,
PHP-FPM and MariaDB services. It verifies container and network ownership,
effective mounts and live HTTP, PHP and SQL readiness before committing active
policy. A failed reserved activation converges on managed suspension. A scoped
mutation timeout can leave a stop pending for the operator to reconcile.

An exact retry of a current completed request returns the receipt with
`already_completed: true` and `readiness_verified: null` without restarting any
service. `hosting runtime-health-web CUSTOMER_ID --json` is an independent,
read-only observation of an active runtime with a current completed activation.
It checks the engine, registry, manifest, storage binding, isolation and
live readiness, then rechecks that the observed runtime is still current.

After operator suspension, use `runtime-state` to confirm physical shutdown.
Reissue any pending stop using the recorded original command and arguments.
Once suspension is complete and the web preflight passes, start manually with
the current suspended revision and a new request ID. The previous start receipt
cannot reactivate the customer.

Installed web-only startup, exact retry and shutdown were exercised on WSL and
Docker Desktop on 2026-11-19. Managed FTPS activation and publication, automatic
boot, customer backup/restore and public ingress remain open.
[Installed start evidence](docs/verification-records.md#managed-web-start-2026-11-19)

### Internal customer filesystem layout

`StorageAdapter.initialize_layout` remains an internal method, now reached through
the installed preparation helper's fixed `layout` dispatch. Before writes it verifies the exact backing-file
loop association, ext4 root inode/device and exact rw mount with
`nosuid,nodev,noexec`. The filesystem root must belong to 0:0 and forbid group/
other writes. It creates only fixed web/database/socket/log/FTP-config directories,
with customer-owned directories 2770 and protected root-owned parents/config.
Atomic identity publication precedes directories; the ready marker makes retries
validation-only. Drift or a different identity is refused rather than repaired.
No OS accounts or recursive ownership changes are performed.

The preparation caller resolves hosting identities and rechecks collisions before
initialization. The helper retains `SYS_ADMIN`/`MKNOD` by default; only the layout/site
invocations add `CHOWN`, `FOWNER`, `FSETID`, `DAC_READ_SEARCH` and its customer volume.
The original layout probe exercised preparation in isolation. See the bounded
[layout evidence](docs/verification-records.md#storage-layout-2026-11-10).

### Development runtime identity reservations (introduced in schema 5)

`hosting.py` owns `customer_runtime`, foreign-key bound to `customer_storage`.
The internal `reserve_customer_runtime`/`get_customer_runtime` API reserves one
immutable equal UID/GID pair and profile `isolated-v1` or `isolated-v2` per
suspended customer. New CLI preparations reserve `isolated-v2`; existing v1
reservations/layouts remain v1 and are never converted automatically.
Trusted callers supply strict integer bounds within 10000–60000 and the set of
unavailable host/image IDs; registry reservations also exclude each other.
The preparation CLI now defaults to range 23000–59999 with explicit configuration
overrides within 10000–60000. No OS accounts are created; only the verified
customer filesystem layout receives its reserved ownership.

Exact intent retries retain the original identity even when collision observations
change. The physical caller rechecks host NSS, the private operator and all four
pinned runtime images, including FTP, before applying an identity. Reservation alone never grants
activation. Migration from schema 4 creates an empty identity table and preserves
existing rows/sessions; installation never migrates. See the bounded
[identity evidence](docs/verification-records.md#runtime-identity-2026-11-10).

### Installed inactive runtime preparation

Root-only `hosting runtime-prepare` requires multi mode, the configured canonical
WSL project path, an operator-provided engine pin and four explicit immutable
`MEOWHOME_CUSTOMER_{WEB,PHP,DB,FTP}_IMAGE` IDs. It observes collisions, reserves
the immutable paired identity, publishes the bundle, prepares/attaches storage,
validates the labelled volume and initializes the layout. It rechecks collisions
before ownership initialization. New `isolated-v2` preparations create protected
registered site directories. Preparation leaves the customer suspended.
`hosting runtime-start-web` separately activates a verified web-only v2 bundle.

`hosting_runtime_files.py` atomically publishes `.hosting-runtime/<customer>` with
protected configuration, manifest and separate app/root secrets. Exact retries
validate existing bytes/metadata and preserve secrets; drift/collisions refuse
without reassignment, rotation, volume replacement or persistent-data cleanup.
Failures retain data for explicit recovery. See the bounded
[installed evidence](docs/verification-records.md#runtime-installed-2026-11-10).

Explicit root-only `hosting runtime-recover CUSTOMER_ID` reuses the existing
identity, bundle/secrets and image under the same engine/configuration checks.
It cannot reserve a replacement identity, publish a missing bundle, prepare a
missing image or repair a layout: `verify-layout` requires existing ready markers.
Every container reference, including stopped containers, blocks volume recovery.
Only exactly matching labels, local driver/scope and ext4 restrictions permit
replacing derived volume metadata when the loop-device option alone changed.
Normal preparation still refuses that mismatch. Recovery rechecks references
and identity immediately before replacement and never removes containers.
The [disposable proof](docs/verification-records.md#runtime-recovery-2026-11-10) demonstrates
loop renumbering. The operator can recover a stopped customer's backing volume
and then request a new web start. Automatic recovery of retained application
containers after a Desktop restart remains open.

### Inactive runtime configuration replacement and administrative control

`hosting runtime-config CUSTOMER_ID --json` reads and validates the existing
public manifest and returns its `manifest_sha256` without exposing SQL credentials.
Root-only
`hosting runtime-update CUSTOMER_ID --revision N --expected-manifest DIGEST --json`
requires the current suspended customer's revision, an existing `isolated-v2`
identity, storage image and ready layout, and the same configured
root/multi/engine/image/canonical-project checks as preparation. The update
refuses legacy `isolated-v1` layouts.

The old manifest and every known bundle byte/metadata are validated before
physical changes. The update verifies the ready v2 layout before creating any
new registered protected site directories. Under the existing preparation and
publication locks, `hosting_runtime_files.py` stages the complete version-1
web/PHP/DB bundle and uses Linux `renameat2(RENAME_EXCHANGE)` for an atomic whole-
directory exchange. Its journal permits exact retry after interrupted staging,
exchange or cleanup; SQL secret bytes, modes and owners are preserved exactly.
Retain the original expected digest and revision when retrying the same update.
Ordinary prepare/recover remain strict validators and never implicitly accept
configuration drift as an update.

Created, stopped and running containers block replacement if they reference the
customer volume or configuration. Configuration binds include ancestors,
descendants and resolved symlink aliases. The only exception is the exact
whole-project bind into `/meowhome` of the verified Compose control adapter.
Additional customer configuration binds and all customer volume references
still block replacement, including on the control container itself.
Malformed or incomplete inventories fail closed. Customer/site records and
canonical `.env` values are rechecked before commit. The operation never stops
or removes containers.

The existing control service exposes four fixed, admin-token-only POST routes,
`/v1/hosting/runtime-prepare`, `/v1/hosting/runtime-recover`,
`/v1/hosting/runtime-update` and `/v1/hosting/runtime-config`. They invoke the
installed CLI with validated operation-specific fields and a required engine
pin. For preparation, recovery and replacement, the runtime owner verifies
the control container's `/meowhome` mapping
on the pinned engine. Local file operations and build inputs use `/meowhome`.
Daemon bind sources and the project hash on customer volumes use the configured
WSL path. Helper builds use the verified control container's Compose project.

The control path reads fresh WSL account files for collision checks alongside
the operator and pinned image identities. For replacement, a fixed ephemeral
helper runs from the pinned FTP image with a read-only host root bind, no
network and only `SYS_CHROOT`. It resolves external bind symlinks in the host
namespace. These checks add no persistent mount to the control service.

The [Docker Desktop / WSL control receipt](docs/verification-records.md#control-runtime-2026-11-10)
records 53 passing checks, including admin HTTP authorization, preparation,
recovery, manifest inspection, replacement, host account file hashes and
refusal of stale manifests, external bind aliases and customer volume
references. Replacement preserved SQL secrets and the second customer's
configuration. The probe verified web/PHP/SQL after manual application startup.
All 18 source hashes matched. Private container metadata stayed unchanged and
cleanup reported no retained containers or volumes. The focused suite passed
82 tests. The non-root WSL suite ran 463 tests with 80 skipped.

The [37-check installed-update receipt](docs/verification-records.md#runtime-update-2026-11-10)
shows stale-digest and stopped config-bind/volume-reference refusals, unchanged
SQL secrets and B configuration, exact retry with the original digest, and
ordinary preparation accepting the updated bundle without activation. After
manual fixture startup, the updated A hostname served HTTP/PHP/SQL, its old
hostname returned 403, and a new registered site's PHP wrote as UID 23000. B's
configuration remained unchanged and its HTTP stayed available. Cleanup reported
no errors or retained containers/volumes; recorded private containers were
unchanged. At that revision the non-root WSL suite ran 439 tests (80 skipped)
and 81 focused root tests passed. The receipt covers the original installed CLI
update path and subsequent manual application startup with immutable Private
Stable fixture images.

The installed inactive lifecycle paths cover web/PHP/DB and optional FTP as
described above. Dashboard integration, the customer HTTP portal and its
authentication integration, active credential reconciliation, application activation, boot, customer
backup/restore, image and release qualification, and production acceptance
remain open.

### Protected site roots (`isolated-v2`, schema 6)

`hosting.py` owns immutable profile reservations; `hosting_storage.py` owns the
profile layout and fixed site-directory operations. In v2, `web` is root:root
0755 and each registered `web/<site-id>` is root:customerGID 2770. Customer code
can write site contents but cannot rename or replace the site entry beneath
`web`. The helper accepts only fixed `sites`/`verify-sites` operations with
validated site IDs. Preparation creates missing site directories; recovery only
verifies them. Drift is refused, with no recursive ownership repair.

This protects the intended future FTP site scope: a disposable Docker probe
showed that a nested `volume.subpath` symlink inside one customer volume can
select its sibling database directory. A fixed `web` mount blocked that link in
the same probe. Volume subpaths alone therefore do not establish the intended
FTP boundary. See the [engine observations](docs/verification-records.md#ftp-subpath-2026-11-10).
The internal FTP renderer now projects these mounts and credentials, but
installed publication and service activation remain pending. `ftp/users.sqlite`
remains the credential owner.

The [v2 preparation/recovery receipt](docs/verification-records.md#sites-v2-2026-11-10)
contains 27 passing checks, including actual ownership/modes, customer content
writes with site-root replacement denied, unchanged retry/secrets and explicit
loop-renumbering recovery. No application containers started in that probe.
The current non-root WSL suite ran 392 tests (48 skipped); 154 focused root tests
passed. Earlier schema-5/v1 receipts above remain historical evidence rather
than proof of the current v2 application runtime.

A separate [installed-v2 application probe](docs/verification-records.md#sites-v2-apps-2026-11-10)
contains 27 passing checks using disposable services from the installed CLI's
prepared bundles. Actual HTTP/PHP/SQL responses show UID 23000/23001, own-content
and database writes, denied SQL global grants/system-user reads/file writes,
`.htaccess` rewrite and unknown-host rejection. The tested A-to-B web addresses
were unreachable over IPv4 and IPv6; this is a bounded network check, not the
full matrix. Cleanup reported no errors and the private installation's recorded
containers were unchanged. These manually started fixtures do not supply an
installed activation or boot path. Lifecycle/boot, customer FTP,
image-consistent backup/restore, host admission budgets and public ingress
acceptance remain open; the frozen private release is unchanged.

### Development customer storage definitions (introduced in schema 4)

`hosting.py` owns `customer_storage`: one immutable storage ID, filesystem UUID,
byte/inode geometry and retry intent per suspended customer. `hosting storage`
reads it; `hosting storage-reserve` records it with the expected customer revision.
An identical request ID and payload reuse the definition; conflicting retries
are refused. These commands perform no Docker operation or image creation.
Direct activation of a customer with a storage definition is refused.

The installer packages `hosting_storage.py` into tools and UI/control sources.
Its internal `prepare` preallocates a private staging image, uses fixed ext4
formatting parameters and atomically links the final path without replacement.
An existing final image is validated and reused, never reformatted or resized.
Retained staging requires matching identity/geometry, full allocation and a clean
read-only `e2fsck`; incomplete preparation requires explicit operator recovery.
Verified attach/detach remain internal. The installer now ships a single-shot
Compose `storage` helper under the default-off `hosting-maintenance` profile.
Its fixed semantic operations have no HTTP endpoint, Docker socket or network;
only the root-owned private project directory `.hosting-storage` is mounted,
not the shared `state` directory. `SYS_ADMIN`, `MKNOD` and loop-device access
remain a broad trusted operator boundary, never a customer-container capability.

Root-only `hosting storage-prepare CUSTOMER_ID` reads the existing definition
and invokes only the installed Compose service, then verifies the result. It
requires multi mode, a confirmed engine pin and the canonical configured
WSL project path. The runtime preparation and web startup commands own the
subsequent attachment and service binding.

`.hosting-storage` is private persistent data. Ordinary private backup and
restore refuse a project with a customer registry, storage or runtime
configuration before touching Docker. Dedicated per-customer backup and
restore, including quiescence and image consistency, remain pending.

The project limits cover reserved customer image bytes and occupied runtime
slots. Separate backup capacity and measured headroom for Windows, WSL and
other Docker projects remain open. See the [storage evidence](docs/B0-PLATFORM.md#registerbindung-und-image-vorbereitung-10112026).

The first customer-isolation target is Docker Desktop/WSL. Keep the validated
private release as a separate checkpoint. Migration must initially be opt-in for
new customer resources; existing operator sites and credentials remain unchanged.
Customer acceptance must prove that uploaded PHP code, FTP logins, browser/API
requests, and database credentials cannot read or change another customer's data
or the administrator's control plane. Merely filtering lists in the UI is not
an isolation implementation.

`MEOWHOME_DOCKER_SOCKET` selects the host engine socket mounted only by control;
the default remains `/var/run/docker.sock`. It supports WSL installations where
native Docker and Docker Desktop coexist without changing global host settings.
Operator CLI commands must address the same engine.

`meowhome_ui` and `meowhome_certbot` must not mount `/var/run/docker.sock`. The only MeowHome service permitted to own that socket is `meowhome_control`, which has no published host port and is attached only to the internal `control_net`. It exposes a fixed operation vocabulary; adding a generic shell, arbitrary container exec, or arbitrary Docker-command endpoint is forbidden.

The UI receives the admin control token. Certbot receives a distinct reload-only token accepted only for `/v1/apache-reload`. Both files are generated under `control/`, owner-only, excluded from Git, and included in owner-only/operator-protected disaster-recovery backups with the rest of project configuration.

Browser-originated mutations are additionally protected at the UI boundary by HTTP Basic authentication, a same-origin Origin/Referer check, and a signed CSRF form token. The UI remains bound to `127.0.0.1` by default.

## Persistence and backup boundaries

A normal backup contains project configuration/tooling plus a logical MariaDB dump. `db/` is intentionally excluded because raw database files are not a portable backup. Generated `ftp/data/` is excluded and rebuilt from its owners after restore. `htdocs/` is optional because it can be large. `backups/` and `.git/` are never nested into backups. Installed backup/restore tools derive the project root from their own location so `sudo` cannot silently redirect operations to `/root/meowhome`; an explicit `MEOWHOME_PROJECT_DIR` remains available for alternate restore targets.

In development 2.9.7-dev.1, backup builds and verifies the final archive inside
its private working directory on the backup filesystem. A same-filesystem hard
link publishes the completed, owner-only archive without replacing an existing
path; timestamp collisions fail. Errors before publication remove the working
files and preserve prior archives. This does not claim power-loss durability or
add a backup retention policy. The frozen 2.9.6 artifacts retain their original
implementation; this fix has not been deployed to the live private installation.

Restore is overlay-only for project configuration. It must never delete paths merely because an older backup did not contain them. Database restore remains explicit and uses the logical dump.

## Extension rules

New capabilities should extend the core contract rather than duplicate it:

1. Add configuration to `.env.example` and validation to `tools/meowhome.py doctor`.
2. Add a Compose service only when a separate runtime process is required.
3. Prefer a tool/subcommand over another independent state store.
4. Preserve stable service/container names unless a migration is provided.
5. Destructive operations require an explicit command and must be reversible from backup.
6. UI actions should call the private control adapter or the same underlying file/tool contracts used by CLI workflows; never reintroduce direct Docker-socket access into the UI.
7. Web content remains host/WSL bind-mounted data. Do not replace `htdocs/` with Docker named volumes without an explicit architecture migration.

## Verification contract

Run the release regression checks on a native Linux filesystem (including WSL)
with the project test dependencies, Docker Compose and mount namespaces available.
Select the intended Docker engine before preparing the test images.
For a named user-owned Docker context, export `DOCKER_CONFIG` pointing to its CLI
configuration directory so the privileged run can select the same context.
Use the same Python environment for both invocations.

```bash
python3 -m pip install -r tests/requirements.txt  # in the local test virtualenv
python3 -B -m tests.run_regression operator
export MEOWHOME_FTP_TEST_IMAGE=meowhome-ftp:regression
export MEOWHOME_PHP_TEST_IMAGE=meowhome-php:regression
export MEOWHOME_WEB_TEST_IMAGE=meowhome-web:regression
docker build -t "$MEOWHOME_FTP_TEST_IMAGE" assets/ftp
docker build -t "$MEOWHOME_PHP_TEST_IMAGE" assets/php
docker build -t "$MEOWHOME_WEB_TEST_IMAGE" assets/web
docker pull mariadb:10.11
sudo --preserve-env=DOCKER_HOST,DOCKER_CONTEXT,DOCKER_CONFIG,MEOWHOME_FTP_TEST_IMAGE,MEOWHOME_PHP_TEST_IMAGE,MEOWHOME_WEB_TEST_IMAGE \
  env PATH="$PATH" "$(command -v python3)" -B -m tests.run_regression full
```

The operator run excludes only cases whose unittest skip reason begins with
`full profile: ` for privileged operations or the release Docker fixture. It reports their count.
Other missing prerequisites fail the run even when unittest declares a skip.
The operator profile exercises installation, upgrades, permission repair, FTP
account management and backup recovery with that user's filesystem access.
The full suite discovers all regression cases as root and enables both Docker
integrations. Local release acceptance requires both commands to pass. A skipped case, failed fixture
or empty collection fails the regression command.

At release close, compare the code in each changed acceptance probe with the operator
or customer outcome it claims. For changed permission, storage and recovery paths,
exercise a known failure in a disposable copy and verify that the check detects it.
The [December regression audit](docs/verification-records.md#regression-audit-2026-12-06)
records examples and the two-customer observations.

```bash
python3 -m py_compile DNSUpdatecloudflare.py meowhome-ui/app/main.py assets/tools/ftp/meowftp.py assets/tools/meowhome.py assets/tools/hosting.py
for script in init-meowhome.sh assets/tools/backup/{backup,restore}.sh assets/tools/{permissions_hardening,warmup}.sh; do bash -n "$script" || exit 1; done
```

When Docker is available, additionally run an installer smoke test and `docker compose config`, then use `tools/meowhome.py doctor` against the installed project.

To rerun just the two disposable integrations after preparing the images:

```bash
sudo --preserve-env=DOCKER_HOST,DOCKER_CONTEXT,DOCKER_CONFIG,MEOWHOME_FTP_TEST_IMAGE,MEOWHOME_PHP_TEST_IMAGE,MEOWHOME_WEB_TEST_IMAGE \
  env PATH="$PATH" MEOWHOME_DOCKER_TESTS=1 "$(command -v python3)" -B -m unittest \
  tests.test_ftp_integration tests.test_restore_integration -v
```

They publish no ports. FTPS tests cover repeated sessions, assigned domain views,
UID collision rejection and edits in both directions between an unprivileged
Linux operator and FTPS using the entrypoint packaged in the image.
Recovery tests run the installed backup and restore scripts in two isolated
Compose projects with MariaDB and the installed Apache, PHP and FTP service definitions.
They request a PHP page through Apache, restore into a fresh database and check
the original FTP login and certificate. The source keeps serving its newer row
from the same containers throughout recovery. A PHP process
in the configured service and an FTPS client edit each other's files on fresh
installation, after explicit permission repair and again after recovery.

## UI projection and generated hosting settings (2.9.1–2.9.2)
Domain/TLS health is read-only over canonical Apache VHosts and installed certificate SANs. The DNS screen displays configured zones/updater process state, not verified public records. Activity history reads the existing audit JSONL; no second event store exists.

The VHost settings editor can rewrite only files that match the exact known MeowHome VHost generator output. Handwritten VHosts remain Advanced-only. Saves recheck the source revision, reject overlapping Apache aliases (glob semantics), validate existing certificate SANs (one-label TLS wildcards), make a VHost backup, and call the existing Apache test/reload with rollback. The SSL/TLS page saves Cloudflare configuration in the locked project `.env` and reconciles its certbot and dns_updater services through Control. The existing workers own DNS and ACME operations.

## Custom VHost alias editing (2.9.3)
Custom VHosts remain canonical Apache files. A conservative ServerAlias-only preview preserves all other bytes; apply rechecks source revision and invokes existing backup/Apache validation/reload. Complex syntax stays Advanced-only. Certbot and DNS updater remain the owners of their own configuration and runtime.

## VHost lifecycle (2.9.4)
Apache .conf files remain canonical. The UI uses one VHost transaction for guided creation, raw save and deletion: version check, backup, Apache test/reload and rollback. Removal keeps webroots, database, DNS and certificates. Certbot and DNS updater remain the owners of automation.

### Shared private VHost boundary (2.9.7 development)

`assets/tools/vhost_names.py` owns normalization and conservative private-file
inventory; `vhost_transactions.py` owns revision checks, backup, publication and
rollback. The installer copies these exact sources to `tools/` and both UI/control
image contexts. Build the installed contexts prepared by `init-meowhome.sh`.
These modules project the existing private files and the hosting owner's customer
reservations; they do not persist another hostname registry.

Guided creation, Advanced saves/deletes, alias edits and generated-site settings
all request the admin-only control operation `/v1/vhost-apply`. It accepts only
file/revision/content, fixes the target directory, and serializes validation,
mutation and Apache test/reload under the POSIX `state/vhost-policy.lock`.
Controlled Apache reload/start/restart, Compose up/recreate and CLI up/web restart
use that same lock and re-read the private inventory before activation. Certbot
retains reload-only authority. UI previews are advisory; the control operation
rechecks the current revision and names. The control-plane metadata repair
command also takes this lock, including when requested by the VHost list page.

New files use configured PUID/PGID and 0664; private backups use 0600 and unique,
non-overwriting names. A rejected change restores prior bytes, owner and mode and
attempts a reload; a failed rollback is reported. Intervening manual file changes
are not overwritten by rollback. State and lock paths reject symlinks and unsafe
permissions; fresh installs create state as 0700, upgrades preserve its mode.
An existing group/world-writable state directory must be corrected explicitly.

The inventory normalizes IDNA/case/trailing dots, considers all direct names and
literal Includes beneath `/etc/apache2/`, and checks intersecting Apache globs
across files, irrespective of port. It rejects ambiguous/dynamic naming, macros,
continuations, inline naming comments, unsupported Includes, symlinks and oversized
files; it does not implement the full Apache grammar. Existing direct wildcard
sets can only be preserved through the editor. Apache remains the syntax/runtime
authority. Direct shell/root edits, Docker commands/restart policies and external
automation do not participate in the cooperative lock; this is not crash recovery
or power-loss durability. Customer reservations now participate in this boundary;
backend bindings, managed routing, restore/reconciliation and provisioning remain
open, so full customer domain lifecycle acceptance is still pending.

## Legacy FTP configuration and access diagnostics (2.9.5)
.env PUID/PGID are authoritative identities. FTP_HOST_UID, FTP_HOST_GID, and
FTP_ENABLED are obsolete fallback variables once canonical keys exist.
meowhome.py cleanup-legacy-ftp-env previews an exact-line removal; --apply
writes a private byte-for-byte backup before atomically removing only those keys.
No runtime service is restarted and FTP SQLite access assignments do not change.

meowhome.py access-review --json is a read-only projection over canonical
FTP SQLite and top-level webroot metadata. A broad FTP entitlement and owner
mismatch remain genuine warnings until reviewed; diagnostics never grant
access, recursively chown user content, or suppress warnings by default.
