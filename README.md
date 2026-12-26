# MiniCA (Rust)

A small Certificate Authority service with a REST API and web UI. Create CAs,
issue certificates, publish CRLs, and download PEM/PKCS#12 bundles — without ever
touching an `openssl` command line.

This is a ground-up Rust rewrite of the original
[minica](./upstream-minica/README.md) (Kotlin + Spring Boot + Angular). It keeps
the same mental model — CAs and certificates managed over a Basic-auth REST API
with admin/viewer roles — while replacing the runtime, storage, and operational
story with something smaller, safer, and easier to run.

> **Getting certificate warnings?** Clients must trust your CA first. See
> [Trusting a MiniCA certificate authority](docs/trusting-the-ca.md) for
> step-by-step setup on operating systems, browsers, command-line tools,
> programming languages, and servers.

## Screenshots

<img width="1728" height="494" alt="image" src="https://github.com/user-attachments/assets/794bc50a-7fc1-4593-bf8c-ed4022d6ba4b" />

<img width="1166" height="926" alt="image" src="https://github.com/user-attachments/assets/fab69d82-f633-43c7-b765-089cdd725b06" />

<img width="1186" height="844" alt="image" src="https://github.com/user-attachments/assets/8f075485-e87d-45db-b2c6-e25c106c891a" />

<img width="1166" height="914" alt="image" src="https://github.com/user-attachments/assets/ce6154b8-b7fd-4c4f-b6b1-212342a4c149" />

<img width="1180" height="863" alt="image" src="https://github.com/user-attachments/assets/546ad117-d2e3-4360-9a7a-fc042cb74788" />

<img width="1183" height="679" alt="image" src="https://github.com/user-attachments/assets/f163b946-aceb-44ea-a969-0320aa1596d4" />


## Feature highlights

- **Single static binary, two dependencies.** The service is one Rust binary
  that shells out to `openssl`. There is no JVM, no application server, and no
  JDK `keytool` to install — the only runtime requirement is `openssl` on
  `PATH`. *Rationale:* the original needed JDK 17+, a Spring Boot fat JAR, and
  `keytool`; this removes an entire language runtime from the deployment.

- **Database-backed, durable state.** All CAs, certificates, users, and CRLs
  live in a bundled SQLite database rather than loose files in a directory tree.
  *Rationale:* state is transactional and easy to snapshot, instead of being
  spread across per-CA folders on disk.

- **First-class CRL support.** Every CA gets a CRL that is (re)generated on
  creation, import, and revocation; issued certs can embed a
  `crlDistributionPoints` URL, and the DER CRL is served at `/crl/{ca_id}`.
  *Rationale:* the original had no certificate revocation at all — once issued, a
  cert could not be revoked.

- **Backup & restore.** One YAML export captures everything durable — users
  (bcrypt hashes), active and soft-deleted CAs/certs, all private material,
  `index.txt`/`serial.txt`, and the CRLs — and restores byte-for-byte into an
  empty database inside a transaction. *Rationale:* real disaster recovery from a
  single file, versioned for forward compatibility.

- **Safer multi-user auth.** A single bootstrap admin lives in the config file;
  all other accounts are managed in the database with **bcrypt-hashed**
  passwords via an Admin Console, with admin/viewer roles. *Rationale:* you don't
  keep every user's plaintext password in a properties file.

- **Concurrency-safe revocation.** Revocation takes a per-CA lock and persists
  the new `index.txt`, serial, and CRL atomically, releasing the lock on error.
  *Rationale:* concurrent revokes can't corrupt the CA's OpenSSL database.

- **Soft delete & restore.** CAs and certificates are soft-deleted and can be
  restored from the Admin Console. *Rationale:* an accidental delete is
  recoverable.

- **Bounded, self-cleaning OpenSSL execution.** Each `openssl` invocation runs in
  a throwaway working directory with a wall-clock timeout (SIGTERM then SIGKILL),
  and abandoned workdirs are swept periodically. *Rationale:* a hung or crashed
  subprocess can't leak processes or temp files.

- **OpenAPI / Swagger UI.** The REST API is documented and explorable in-browser
  at `/swagger`. *Rationale:* discoverable, testable API instead of README-only
  docs.

- **Companion Go CLI.** A small [`minica cert` CLI](./cli/README.md) drives the
  API end-to-end — create a cert and save the PEM, key, PKCS#12, its password,
  and the CA cert — configured by flags, `MINICA_*` env vars, or a `~/.minica`
  file. *Rationale:* automate issuance from scripts without hand-rolling the API
  calls and CSRF handling.

## Documentation

- [Upgrading from MiniCA 1.0.x (Kotlin)](docs/upgrading-from-1.0.md) — the
  `--import-legacy` migration of an old data directory.
- [Running behind an Nginx reverse proxy](docs/reverse-proxy.md) — TLS
  termination, an isolated Docker network, SSO header auth.
- [Trusting a MiniCA certificate authority](docs/trusting-the-ca.md) — adding
  the CA to Linux, Windows, macOS, Android, browsers, curl/wget, Python, Java,
  Go, Node, Nginx, Docker, LLDAP, yt-dlp.
- [Go CLI](cli/README.md) — issuing certificates from scripts.

## Why this is a better version of minica

| Aspect | Original minica | MiniCA (Rust) |
| --- | --- | --- |
| Runtime | JVM + Spring Boot + JDK `keytool` | Single Rust binary + `openssl` |
| Storage | Per-CA directories on disk | Bundled SQLite database |
| Revocation / CRL | None | CRL generation, revocation, distribution points |
| Backup/restore | Copy the directory tree | One transactional YAML export/restore |
| User passwords | Plaintext in config | Bootstrap admin in config; DB users bcrypt-hashed |
| Delete safety | Hard delete | Soft delete with restore |
| Subprocess safety | — | Timeout-bounded, self-cleaning workdirs |
| Automation | REST API | REST API + OpenAPI/Swagger + Go CLI |

In short: the original proved the model — a friendly REST/UI front end over
`openssl` so you never memorize its flags. This rewrite keeps that ergonomics
win and hardens everything around it: fewer moving parts to deploy, durable and
backup-able state, real revocation, hashed credentials, and safe concurrency.

### Honest trade-offs

- **No JKS output.** Dropping the JDK dependency also drops `keytool`-produced
  JKS keystores; downloads are PEM and PKCS#12. Each CA does offer a public,
  certificate-only PKCS#12 truststore (password `changeit`) that Java loads as
  a `trustedCertEntry`. If your toolchain needs JKS, convert from PKCS#12.
- **CRLs are not auto-refreshed on a timer.** A CRL is regenerated on
  create/import/revoke, so a quiet CA can serve a CRL past its `nextUpdate` until
  the next change.

## Getting started

1. **Configure.** Generate a starter config from the bundled sample, then edit it:
   ```sh
   minica --gen-config        # writes ./config.yaml (won't overwrite an existing one)
   ```
   Set the server bind/port and `base_path`, `public_base_url` (used for CRL
   distribution URLs and links behind a proxy), the `openssl` path, and the
   bootstrap `admin` user. The bootstrap password may be a **bcrypt hash**
   (recommended — generate one with `minica --gen-password`) or plaintext; a
   plaintext bootstrap password still works but logs a warning at startup. All
   other users are bcrypt-hashed in the DB.

2. **Run the service.**
   ```sh
   cargo run --release -- --start -c config.yaml
   # or, from a built binary:
   ./minica --start -c config.yaml
   ```
   The UI and API are served under `base_path` (default `/minica`); Swagger is at
   `/minica/swagger`. `/` redirects to `/minica/`, a public (no login) directory
   of CA cards with filtering, paging and CA certificate downloads; its
   **Login** button leads to the signed-in UI at `/minica/cas`, whose top bar
   has a **Sign out** link (Basic auth sessions; with reverse-proxy header auth
   the proxy owns the session). Downloaded files are named after the
   certificate's common name (`Homelab_CA.pem`, `web.home.lan.p12`, ...); the
   CA certificate is also offered as a DER `.crt` for Android. Run
   `minica --help` to see all actions (`--start`, `--gen-config`,
   `--gen-password`, `--verify-password`, `--import-legacy`).

   **Templates.** The **Templates** page (top bar, every signed-in user) holds
   global presets for the "New CA" / "New Certificate" forms: country, state,
   city, organization, unit, validity, digest and key profile, each optional.
   A template can apply to CAs, certificates or both, and one per form can be
   marked *default* so it fills the form automatically; the others appear in
   the form's Template drop-down. Administrators manage them in the UI or via
   `/api/templates`; they are stored in the database and included in backups.
   Fields a template leaves unset keep the form's own value, which on the
   certificate form is the issuing CA's subject.

3. **Issue certs from the CLI.** See [cli/README.md](./cli/README.md):
   ```sh
   cd cli && go build -o mcacli .
   MINICA_URL=http://127.0.0.1:9988/minica MINICA_USER=admin \
   MINICA_PASSWORD=adminpass MINICA_CA_ID=<ca-id> \
   ./mcacli cert --cn test1.example.com --hostnames a.com,b.com,10.0.0.5
   ```
   (`adminpass` is the sample config's placeholder; change it before any real
   use. Prefer `MINICA_PASSWORD` in the environment or a `chmod 600 ~/.minica`
   over `--password`, which other local users can see in the process list.)

### Running with Docker

Every release is published to Docker Hub as a multi-arch image (`linux/amd64`
and `linux/arm64`): `wushilin/minica:<version>` (e.g. `1.5.0`) and
`wushilin/minica:latest`, and to the GitHub Container Registry under the same
name (`ghcr.io/wushilin/minica:<version>`). It is based on Alpine with a current OpenSSL, runs as
the unprivileged user `minica` (uid/gid `10001`), and keeps all state under
`/data`. Podman accepts the same commands (use `docker.io/wushilin/minica:...`).

1. **Hash an admin password** (the default `adminpass` is publicly known):
   ```sh
   docker run --rm --entrypoint /opt/minica/minica wushilin/minica:1.5.0 \
     --gen-password 'your-admin-password'
   # prints a bcrypt hash such as $2b$12$...
   ```

2. **Start MiniCA** with a named volume for `/data`. Single-quote the hash so
   the shell does not expand its `$` signs:
   ```sh
   docker run -d --name minica --restart unless-stopped \
     -p 9988:9988 \
     -v minica-data:/data \
     -e MINICA_ADMIN_PASSWORD='$2b$12$...' \
     -e MINICA_PUBLIC_BASE_URL=http://ca.example.com:9988/minica \
     wushilin/minica:1.5.0
   ```
   `MINICA_PUBLIC_BASE_URL` is the address clients use to reach MiniCA; it goes
   into the CRL distribution URLs of issued certificates. Any other setting can
   be changed the same way (see the variables below).

3. **Open** `http://<host>:9988/minica/` and sign in as `admin` with your
   password. The API is at `/minica/api` and Swagger at `/minica/swagger`.

4. **Upgrade** by replacing the container and keeping the volume:
   ```sh
   docker pull wushilin/minica:<new-version>
   docker rm -f minica
   docker run -d --name minica ...same options... wushilin/minica:<new-version>
   ```
   The database is migrated automatically on startup; a copy of the old one is
   kept next to it as `db.sqlite.pre-migrate-<timestamp>.bak`. Coming from
   the Kotlin **1.0.x** series (files under `minica.root`, no database)?
   Follow [Upgrading from MiniCA 1.0.x](docs/upgrading-from-1.0.md): a one-off
   `--import-legacy` run brings the old CAs and certificates, with their ids
   and passwords, into the new database.

**Using a host directory instead of a named volume:** it must be owned by
`10001:10001`, or MiniCA exits with `Permission denied`:
```sh
mkdir -p /srv/minica && sudo chown -R 10001:10001 /srv/minica
docker run -d --name minica -p 9988:9988 -v /srv/minica:/data ... wushilin/minica:1.5.0
# rootless Podman: podman unshare chown -R 10001:10001 /srv/minica
# (add :Z to the -v option on SELinux hosts)
```

### Docker-friendly environment variables

Any value in the config file may be written as `{{ENV:VAR:default}}`: it
resolves to the environment variable `VAR` when set, otherwise to the default
after the second colon. `{{ENV:VAR}}` with no default resolves to an empty
string when the variable is unset. Variable names and fallback values are
trimmed. Variable names must match `[A-Za-z_][A-Za-z0-9_]*`. Fallback values
may contain colons, and percent escapes in fallbacks are decoded on a
best-effort basis, so `}}` can be written as `%7D%7D`. Only strict `%HH` hex
escapes are decoded; `+` is left as a literal plus. Resolution happens after
the file is read and before YAML parsing, so tokens don't need quoting and may
expand to any YAML value.

```yaml
auth:
  users:
    enabled: {{ENV:MINICA_BASIC_AUTH_ENABLE:true}}
    list:
      - username: {{ENV:MINICA_ADMIN_USER:admin}}
        password: {{ENV:MINICA_ADMIN_PASSWORD:adminpass}}
        role: admin
  headers:
    enabled: {{ENV:MINICA_HEADER_AUTH_ENABLE:false}}
    trusted_remotes:
      - '{{ENV:MINICA_TRUSTED_REMOTE_1:-}}'
```

> **Security: override the default admin password.** With no overrides,
> `config.yaml.docker` (and therefore the container image) binds to `0.0.0.0`
> and configures the bootstrap admin as `admin` / `adminpass` — a publicly
> known password, logged as a warning at startup. That is only acceptable for
> throwaway test containers. For any other deployment, set
> `MINICA_ADMIN_PASSWORD`, preferably to a bcrypt hash:
>
> ```sh
> minica --gen-password > admin-password.bcrypt   # prompts for the password
> podman run ... -e MINICA_ADMIN_PASSWORD="$(cat admin-password.bcrypt)" minica:local
> ```
>
> or pass it via `--env-file`, a Docker/Podman secret exposed as an env var, or
> a Kubernetes Secret (`env.valueFrom.secretKeyRef`). Set `MINICA_HOST` as well
> if the server should not listen on every interface.

[config.yaml.docker](./config.yaml.docker) is a fully parameterised template —
every setting has a `MINICA_*` variable whose default matches
`config.yaml.example`, except that the container image overrides mutable paths
under `/data`. Treat `/data` as persistent storage: use a Docker/Podman named
volume, a bind mount, or a Kubernetes PersistentVolumeClaim. If `/data` is not
persistent, the SQLite database and generated CA/certificate state are lost when
the container is removed.

- `/data/runtime` for runtime state
- `/data/sqlite` for the SQLite database folder
- `/data/logs/minica.log` for logs
- `/data/runtime/openssl-work` for OpenSSL temporary workdirs

To use the published image, see [Running with Docker](#running-with-docker).
Every CI run smoke-tests the image with `docker/test.sh`. Set `MINICA_CONTAINER_ENGINE=docker` to run
that test with Docker, and `MINICA_TEST_IMAGE=<tag>` to test an image you
already built.

Build the local image with Podman:

```sh
docker/build.sh minica:local
```

`build.sh`, `package.sh`, and `docker/build.sh` build for the host
architecture (`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`);
set `MINICA_TARGET=<rust-target-triple>` to override. When building the image
by hand on a non-x86_64 host, pass the same triple with
`--build-arg RUST_TARGET=aarch64-unknown-linux-musl`.

The server runs as the unprivileged user `minica` (uid/gid `10001`). A new
named volume inherits the right ownership automatically; a bind mount, or a
volume created by an older image that ran as root, must be owned by
`10001:10001` (`sudo chown -R 10001:10001 <dir>`, or
`podman unshare chown -R 10001:10001 <dir>` for a rootless Podman bind mount).

Run it with `/data` mounted:

```sh
podman run --rm -p 9988:9988 -v minica-data:/data \
  -e MINICA_ADMIN_PASSWORD='$2b$12$...' \
  minica:local
```

Docker uses the same image recipe. If you prefer Docker instead of Podman:

```sh
./build.sh
docker build -f docker/Dockerfile -t minica:local .
# on arm64 hosts: docker build --build-arg RUST_TARGET=aarch64-unknown-linux-musl ...
docker run --rm -p 9988:9988 -v minica-data:/data \
  -e MINICA_ADMIN_PASSWORD='$2b$12$...' \
  minica:local
```

When MiniCA resolves environment tokens at startup, it prints each resolved
variable to stderr. Password-like names are masked (`MINICA_ADMIN_PASSWORD ->
a*******s`), and any set `MINICA_` variable not referenced by the loaded config
prints a warning.

Common Docker-friendly variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `MINICA_HOST` | `0.0.0.0` | Server bind address. |
| `MINICA_PORT` | `9988` | Server port. |
| `MINICA_BASE_PATH` | `/minica` | UI/API base path. `/` or empty mounts at the root. |
| `MINICA_SECURE_COOKIES` | `false` | Mark the CSRF/flash cookies `Secure`. Enable only when browsers always reach MiniCA over HTTPS. |
| `MINICA_PUBLIC_BASE_URL` | `http://127.0.0.1:9988/minica` | External URL used in links and CRL distribution points. |
| `MINICA_CRL_ENABLED` | `true` | Enable CRL generation and serving. |
| `MINICA_CRL_NEXT_UPDATE_DAYS` | `30` | CRL `nextUpdate` interval. |
| `MINICA_EXTRA_LONG_VALIDITY` | `false` | Raise the validity limit from 7350 days to 3,000,000 days, ending no later than 9999-12-31. Some clients reject very long lifetimes. |
| `MINICA_RUNTIME_FOLDER` | `/data/runtime` in the image | Runtime state folder. |
| `MINICA_DB_FOLDER` | `/data/sqlite` in the image | Folder containing `db.sqlite`. |
| `MINICA_LOG_FILE` | `/data/logs/minica.log` in the image | Log file path. |
| `MINICA_LOG_ROTATE_SIZE_BYTES` | `10485760` | Log rotation size. |
| `MINICA_LOG_MAX_BACKUPS` | `10` | Number of rotated log files to keep. |
| `MINICA_LOG_COMPRESS` | `true` | Compress rotated logs. |
| `MINICA_OPENSSL_PATH` | `/usr/bin/openssl` | OpenSSL binary path. |
| `MINICA_OPENSSL_TIMEOUT_SECONDS` | `15` | Per-command OpenSSL timeout. |
| `MINICA_OPENSSL_WORKING_ROOT` | `/data/runtime/openssl-work` in the image | OpenSSL temporary working root. |
| `MINICA_OPENSSL_KEEP_FAILED_WORKDIRS` | `false` | Keep failed OpenSSL workdirs for debugging. |
| `MINICA_OPENSSL_REAP_AFTER_HOURS` | `24` | Age threshold for cleaning abandoned OpenSSL workdirs. |
| `MINICA_BASIC_AUTH_ENABLE` | `true` | Enable config/bootstrap Basic auth. |
| `MINICA_ADMIN_USER` | `admin` | Bootstrap admin username. |
| `MINICA_ADMIN_PASSWORD` | `adminpass` | Bootstrap admin password or bcrypt hash. Use `minica --gen-password`. **The default is for tests only — always override it.** |
| `MINICA_ADMIN_ROLE` | `admin` | Bootstrap account role. |
| `MINICA_HEADER_AUTH_ENABLE` | `false` | Enable reverse-proxy header auth. |
| `MINICA_HEADER_USERNAME` | `Remote-User` | Header carrying the authenticated username. |
| `MINICA_HEADER_GROUP` | `Remote-Groups` | Header carrying user groups. |
| `MINICA_HEADER_ADMIN_GROUP` | `admin` | Group that grants admin role. |
| `MINICA_HEADER_VIEWER_GROUP` | `user` | Group that grants viewer role. |
| `MINICA_TRUSTED_REMOTE_1` ... `MINICA_TRUSTED_REMOTE_10` | `-` | Trusted reverse-proxy peers, as IPs or CIDRs. Unset slots are ignored. With header auth enabled, an empty trusted list is rejected at startup. |
| `MINICA_HEADER_TRUST_ALL_REMOTES` | `false` | Explicitly trust identity headers from any peer when no trusted remote is set. Only safe if the port is reachable solely through the proxy; logs a security warning. |

```sh
podman run --rm -p 8443:8443 -v minica-data:/data \
  -e MINICA_PORT=8443 \
  -e MINICA_ADMIN_PASSWORD='$2b$12$...' \
  -e MINICA_HEADER_AUTH_ENABLE=true \
  -e MINICA_TRUSTED_REMOTE_1=10.0.0.7 \
  minica:local
```

Docker equivalent:

```sh
docker run --rm -p 8443:8443 -v minica-data:/data \
  -e MINICA_PORT=8443 \
  -e MINICA_ADMIN_PASSWORD='$2b$12$...' \
  -e MINICA_HEADER_AUTH_ENABLE=true \
  -e MINICA_TRUSTED_REMOTE_1=10.0.0.7 \
  minica:local
```

### Admin Console configuration

Admins can manage some settings in **Admin Console > Configuration**, without
editing the config file or restarting:

- Editable keys: `public_base_url`, `crl.enabled`, `crl.next_update_days` and
  `certificates.extra_long_validity`.
- Precedence: SQLite, then the config file, then environment variables
  referenced by the file, then built-in defaults.
- A disabled setting is treated as not defined. An enabled unknown key is
  stored but has no effect.
- Server, storage, OpenSSL, logging and auth settings stay file-only.
- The Effective configuration table shows every value and its source, with
  passwords masked. Changes are recorded in the change history.
- To recover from a bad value, start with `--start --ignore-db-config`.

### Using LibreSSL instead of OpenSSL

MiniCA shells out to the `openssl` binary, and every subcommand it uses
(`genpkey`, `req`, `ca` — including `copy_extensions`, `-gencrl`, `-revoke`,
`-crl_reason` — `crl`, `pkcs12 -export`, `verify`, `x509`) is also provided by
LibreSSL; the one OpenSSL-only flag MiniCA used (`x509 -ext`) has an automatic
fallback. To use LibreSSL, just point the config at its binary:

```yaml
openssl:
  path: /usr/bin/openssl        # OpenBSD (LibreSSL is the system openssl)
  # path: /usr/local/opt/libressl/bin/openssl   # Homebrew libressl
  # path: /usr/bin/eopenssl33                   # some Linux libressl packages
```

Caveats:

- **CA truststore download.** The per-CA PKCS#12 truststore is built with
  `openssl pkcs12 -export -jdktrust`, which needs OpenSSL 3.2 or newer. With
  LibreSSL or OpenSSL 3.0/3.1 (e.g. Ubuntu 24.04, Debian 12), MiniCA builds
  the same truststore itself (the certificate stored unencrypted, with the
  same alias, Java trust attribute and HMAC-SHA256 MAC), so Java still loads
  it as a `trustedCertEntry`.
- **PKCS#12 encryption defaults.** LibreSSL's `pkcs12 -export` still defaults
  to 3DES for keys and 40-bit RC2 for certificates (OpenSSL 3 uses AES-256 +
  PBKDF2). The resulting `.p12` bundles import fine into Windows, Java, and
  browsers, but *reading* an RC2-encrypted bundle with an OpenSSL 3.x client
  needs its legacy provider (`openssl pkcs12 -legacy ...`).
- Compatibility was verified against the LibreSSL manual and sources; if you
  hit an issue with a specific LibreSSL version, set
  `openssl.keep_failed_workdirs: true` and check the logged command that
  failed.

### Running behind a reverse proxy

Put Nginx (or Caddy, Traefik, ...) in front of MiniCA to terminate TLS and
keep MiniCA on an isolated network. Set `MINICA_PUBLIC_BASE_URL` to the
proxy's address (it ends up in CRL URLs and public links), keep `base_path`
the same on both sides, and turn on `MINICA_SECURE_COOKIES` once everything is
HTTPS. A complete Docker Compose + `nginx.conf` example, including the
`internal: true` network and the SSO variant, is in
[docs/reverse-proxy.md](docs/reverse-proxy.md).

### Reverse-proxy (SSO) header authentication

MiniCA can trust an authenticating reverse proxy (Authelia, oauth2-proxy,
Traefik forward-auth, ...) to identify users via request headers. You can run
this instead of Basic auth, or alongside Basic auth. In header-only mode no
local account is needed at all. Both `auth.users` and `auth.headers` may be
configured side by side, each with an `enabled` toggle (default true when the
section is present). At least one mode must be enabled. When both are enabled,
requests with a header-auth identity use header auth; requests without identity
headers fall back to Basic auth, which keeps CLI access usable beside
browser/proxy SSO.

When `auth.headers.enabled` and `auth.users.enabled` are both `true`, MiniCA
uses this order:

- If the configured username header is missing or empty, Basic auth handles the
  request.
- If the username header is present, header auth handles the request; failed
  trust or group checks do not fall back to Basic auth.
- A header-auth user in `admin_group` gets admin access, even if they are also
  in `viewer_group`.
- A header-auth user in `viewer_group` plus any other non-admin groups gets
  viewer access.
- A header-auth user in neither `admin_group` nor `viewer_group`, or with no
  group header, is denied.

```yaml
auth:
  users:
    enabled: false               # or omit the whole section
    list: []
  headers:
    enabled: true
    username: Remote-User        # header carrying the authenticated user id
    group: Remote-Groups         # header carrying the group list
    admin_group: admin           # group that grants the admin role
    viewer_group: user           # group that grants the viewer role
    # Honor identity headers only from these peers (IPs or CIDRs) — typically
    # the upstream reverse proxy. An empty list is rejected at startup.
    trusted_remotes:
      - 127.0.0.1
      - 10.0.0.0/8
```

- The group header accepts `a,b`, `a;b`, or a JSON array `["a","b"]`; group
  names match case-insensitively.
- There is no browser login prompt for header-auth failures.
- `trusted_remotes` matches the **TCP peer** of the connection, not
  `X-Forwarded-For` — behind a chain of proxies, list the last hop. A request
  from an untrusted peer gets a page naming the declared identity, e.g.
  *user 'xyz' was declared by untrusted remote 192.168.1.5*.
- Only enable this when MiniCA is reachable exclusively through the proxy, and
  pin the proxy with `trusted_remotes`: with header auth enabled, the server
  refuses to start when the trusted list is empty. CSRF protection stays
  enabled.

> **Note:** Like the original, this is intended for development and internal/test
> environments where standing up a full enterprise PKI is overkill.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
