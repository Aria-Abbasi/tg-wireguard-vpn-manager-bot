# tg-wireguard-vpn-manager-bot

A self-hosted Telegram bot for managing a small WireGuard network without editing server files by
hand. Authorized members create their own peers, receive a ready-to-import `.conf` profile and QR
code, rotate or disable keys, and revoke access. Administrators can issue time-limited guest passes
that are removed automatically when they expire.

The bot owns the peer lifecycle, not the network namespace: it allocates addresses, renders the
complete desired interface configuration, applies it with `wg syncconf`, and reconciles handshake and
transfer statistics from `wg show dump`. All state lives in a local SQLite database encrypted for key
material, so restarts are boring.

```
Python 3.11 / 3.12   aiogram 3   SQLite WAL   X25519   Fernet   APScheduler   Docker
```

## The problem

A private WireGuard server is easy to run and annoying to operate. Every new laptop means allocating
an address, generating three keys, editing `wg0.conf`, reloading the interface, producing a client
profile, and remembering to remove the peer when somebody leaves. Temporary access is worse: somebody
asks for VPN for an afternoon, and three weeks later their key is still installed.

This project turns that workflow into a conversation. The server is the source of truth, allocation is
transactional, profiles are generated from live database state, and guest passes expire on their own.

## Features

- Self-service peer creation with an FSM name/confirmation flow and a one-command form.
- Genuine Curve25519 keypairs using `cryptography`'s X25519 implementation.
- Private and preshared keys encrypted at rest with a Fernet key from the environment.
- Collision-free IPv4 and optional ULA IPv6 allocation with deterministic reuse.
- Strict WireGuard client profiles, QR codes, and sanitized download names.
- Full-interface synchronization through an argv-only WireGuard adapter.
- Handshake and transfer statistics mapped back by public key.
- Guest passes limited by configuration and revoked by a 60-second scheduler.
- Paginated peer lists, owner checks, administrator checks, and audit logging.
- SQLite WAL persistence with foreign keys, busy timeout, and transactional writes.
- Explicit dry-run mode that never invents statistics or claims peers are installed.
- Offline test suite covering cryptography, allocation, persistence, adapters, handlers, and jobs.

## Architecture

```mermaid
flowchart TB
    subgraph Telegram
        U[Member or administrator]
        API[Telegram Bot API]
    end

    subgraph Bot["Bot process"]
        DP[aiogram Dispatcher]
        MW[Allowlist middleware]
        START[Start / help router]
        PEERS[Peer router and FSM]
        GUEST[Guest router and FSM]
        STATS[Stats router]
        FB[Fallback router]
        ADMIN[PeerAdminService]
        SYNC[InterfaceSyncService]
        SCHED[60 second scheduler]
        FMT[Formatting and keyboards]
    end

    subgraph Storage["Local state"]
        DB[(SQLite WAL)]
        STATE[Server config and temp files]
        KEY[WG_SECRET_KEY]
    end

    subgraph Host["WireGuard host"]
        DRV[ShellWireGuardDriver]
        WG[wg and wg-quick]
        IFACE[WireGuard interface]
    end

    U --> API --> DP
    DP --> MW
    MW --> START
    MW --> PEERS
    MW --> GUEST
    MW --> STATS
    MW --> FB
    PEERS --> ADMIN
    GUEST --> ADMIN
    ADMIN --> DB
    ADMIN --> KEY
    ADMIN --> FMT
    ADMIN --> SYNC
    SYNC --> DB
    SYNC --> STATE
    SYNC --> DRV
    SCHED --> SYNC
    SCHED --> DB
    SCHED --> API
    DRV --> WG --> IFACE
```

Every message and callback passes the allowlist middleware before any handler runs. The middleware
also computes the administrator flag from configuration, never from callback data. Handlers call a
single `PeerAdminService` for ownership checks, allocation, encryption, and audit records, and call
`InterfaceSyncService` when the host interface must change.

## Peer and guest state flow

```mermaid
stateDiagram-v2
    [*] --> Idle
    state "Waiting for peer name" as PeerName
    state "Confirmation card" as PeerConfirm
    state "Guest hours" as GuestHours
    state "Guest label" as GuestLabel
    state "Guest created" as GuestCreated

    Idle --> PeerName: /newpeer without a name
    Idle --> PeerConfirm: /newpeer with a name
    PeerName --> PeerName: invalid name
    PeerName --> PeerConfirm: valid name and free address
    PeerName --> Idle: /cancel
    PeerConfirm --> Idle: Create peer
    PeerConfirm --> Idle: Cancel
    PeerConfirm --> Idle: /cancel

    Idle --> GuestHours: /guest without arguments
    GuestHours --> GuestHours: invalid hours
    GuestHours --> GuestLabel: hours in range
    GuestHours --> GuestCreated: /guest hours label
    GuestLabel --> GuestCreated: label or /skip
    GuestHours --> Idle: /cancel
    GuestLabel --> Idle: /cancel
    GuestCreated --> Idle: profile and QR delivered
```

The confirmation card is intentionally not a reservation. The address shown is the next address the
allocator would pick; the transaction that reserves it happens only when the user presses **Create
peer**. If another peer wins the race, the confirmation reports the failure and the user can retry.

## Commands

| Command | Who can use it | Behavior |
| --- | --- | --- |
| `/start` | Allowlisted users | Clears stale state, shows the main menu and a short welcome. |
| `/help` | Allowlisted users | Shows the command list, peer controls, and safety note. |
| `/newpeer <name>` | Allowlisted users | Validates the name, shows an address preview, and asks for confirmation. Without an argument it starts the name FSM. |
| `/guest <hours> [label]` | Allowlisted users when guest passes are enabled | Creates a guest peer expiring after 1 to `GUEST_MAX_HOURS` hours. Without arguments it asks for hours, then a label or `/skip`. |
| `/peers` | Administrators | Paginated list of every active peer, six per page. |
| `/mypeers` | Allowlisted users | Paginated list of peers owned by the caller. |
| `/stats` | Allowlisted users | Interface state, active/online/idle counts, guest count, total transfer, pool usage, last and next sync. |
| `/cancel` | Allowlisted users | Clears any FSM state and returns to the menu. |

All commands are also declared through `setMyCommands` at startup, so Telegram's command menu matches
the implementation.

## Inline buttons and callback data

Callback payloads are compact and typed with aiogram's `CallbackData`.

| Callback prefix | Fields | Actions |
| --- | --- | --- |
| `nav` | `view` | `menu`, `help`, `newpeer`, `guest`, `peers`, `mypeers`, `stats`, `cancel` |
| `lst` | `page`, `scope` | `mine` or `all`; page number |
| `pr` | `action`, `peer_id`, `page`, `scope` | `view`, `qr`, `config`, `rotate`, `toggle`, `revoke`, `revoke_yes`, `revoke_no`, `create` |

| Button | Where it appears | Effect |
| --- | --- | --- |
| New peer | Main menu, help | Starts the name FSM. |
| Guest pass | Main menu, help | Starts the guest hours FSM; hidden when disabled. |
| My peers / All peers | Main menu, help | Opens a scoped paginated list. `All peers` is administrator-only. |
| Stats / Help | Main menu, help | Renders the statistics or command reference. |
| Create peer / Cancel | Confirmation card | Commits the allocation or discards the flow. |
| QR code / Show config | Peer detail | Sends a protected QR photo or `.conf` document to the caller's private chat. |
| Rotate keys | Peer detail | Replaces the keypair and preshared key, resets counters, and resends the profile. |
| Disable / Enable | Peer detail | Toggles the peer in the desired server configuration. |
| Revoke | Peer detail | Opens a confirmation card that releases the address when confirmed. |
| Previous / Next / Refresh | Peer list | Edits the list in place; boundary buttons are omitted. |
| Back to list / Menu | Detail and confirmation views | Returns to the scoped list or main menu. |

Stale, malformed, and unknown callbacks are answered by the fallback router instead of failing
silently. Callback ownership is re-checked against the database on every action.

## Quickstart

### Prerequisites

- Linux with WireGuard support and the `wg`, `wg-quick`, and `ip` binaries.
- Python 3.11 or newer, or Docker with host networking.
- An interface that already exists and has the server address assigned.
- Permission to run `wg syncconf` on that interface (root or `CAP_NET_ADMIN`).
- A Telegram bot token from BotFather and the numeric Telegram ids of every allowed user.

The bot applies WireGuard settings and peers. It does not create the interface or assign its address;
those are host bootstrap steps:

```bash
sudo ip link add dev wg0 type wireguard
sudo ip address add 10.8.0.1/24 dev wg0
sudo ip link set wg0 up
```

### 1. Configure

```bash
cp .env.example .env
umask 077
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
python -c "from wg.key_and_ipam import encode_key, generate_private_key; print(encode_key(generate_private_key()))"
```

Put the first output in `WG_SECRET_KEY` and the second in `WG_SERVER_PRIVATE_KEY`. Set
`BOT_TOKEN`, `ALLOWED_USER_IDS`, and at least one administrator in `ADMIN_USER_IDS`. Keep the
`.env` file readable only by the service account.

### 2. Install and test

```bash
make install
make test
make lint
```

`make install` creates `.venv` and installs the project with development dependencies.
`make test` runs the offline suite. `make lint` runs Ruff.

### 3. Run

```bash
make run
```

`make run` loads `.env` when present and starts long polling plus the reconciliation scheduler. On a
server, run it under a process supervisor rather than an interactive shell.

### Docker Compose

```bash
cp .env.example .env
docker compose up -d --build
docker compose logs -f bot
```

The compose service uses host networking, adds only `NET_ADMIN`, runs as the non-root
`wgmanager` user, persists state in the `wg-state` volume, and health-checks the process with
`python main.py --check`. The image grants `CAP_NET_ADMIN` as a file capability on the `wg` binary
so the non-root process can apply interface configuration. The host interface must already exist.
Mounting host files into the container is not required; the bot reads the server private key from
the environment.

## Configuration reference

Every variable is read once at startup by `config.Settings`. Missing secrets stop a production start
with a clear error; imports and tests never require a live token.

| Variable | Default | Required | Purpose |
| --- | --- | --- | --- |
| `BOT_TOKEN` | none | yes | Telegram BotFather token. |
| `ALLOWED_USER_IDS` | empty | yes | Comma-separated numeric Telegram ids allowed to use the bot. |
| `ADMIN_USER_IDS` | empty | no | Subset of allowed ids that may list and manage every peer. |
| `OWNER_ID` | empty | no | Optional owner id; must also be allowlisted and is treated as an administrator. |
| `WG_INTERFACE` | `wg0` | no | Interface name; validated against a strict 15-character allowlist. |
| `WG_IPV4_SUBNET` | `10.8.0.0/24` | no | Peer IPv4 pool; the server takes the first host and the network/broadcast are reserved. |
| `WG_IPV6_SUBNET` | empty | no | Optional ULA peer pool under `fc00::/7`; empty disables IPv6. |
| `WG_DNS` | `1.1.1.1,1.0.0.1` | no | Comma-separated DNS addresses written into client profiles. |
| `WG_ENDPOINT` | `vpn.example.com:51820` | no | Public host and port clients connect to; the port also becomes `ListenPort`. |
| `WG_ALLOWED_IPS` | `0.0.0.0/0,::/0` | no | Routes sent to clients. |
| `WG_PERSISTENT_KEEPALIVE` | `25` | no | Client keepalive in seconds, 1 to 65535. |
| `WG_SERVER_PRIVATE_KEY` | empty | yes | Base64 32-byte server private key used in the generated interface configuration. |
| `WG_SECRET_KEY` | empty | yes | Fernet key encrypting peer private and preshared keys at rest. |
| `WG_DRY_RUN` | `false` | no | Log commands without applying them; never reports installed peers or fake statistics. |
| `WG_COMMAND_TIMEOUT_SECONDS` | `15` | no | Timeout applied to each `wg`/`wg-quick`/`ip` subprocess. |
| `WG_STATE_DIR` | `/var/lib/wg-manager` | no | Directory for the generated server config and temporary files. |
| `WG_DB_PATH` | `data/wg-manager.sqlite3` | no | SQLite database path; WAL sidecars are created beside it. |
| `GUEST_ENABLED` | `true` | no | Enables guest creation, the guest button, and the guest command. |
| `GUEST_MAX_HOURS` | `168` | no | Maximum guest lifetime, 1 to 168 hours. |
| `SYNC_INTERVAL_SECONDS` | `60` | no | Reconciliation and expiry interval, 5 to 3600 seconds. |
| `LOG_LEVEL` | `INFO` | no | Root log level; logs are emitted as single-line JSON. |

## Data model

```sql
users(user_id, username, first_name, is_admin, created_at, last_seen_at)
peers(id, name, owner_id, public_key, private_key_enc, preshared_key_enc,
      address_v4, address_v6, enabled, is_guest, created_at, updated_at,
      expires_at, last_handshake, rx_bytes, tx_bytes, revoked_at)
ip_allocations(ip PRIMARY KEY, family, peer_id, allocated_at)
audit_log(id, actor_id, action, peer_id, detail, created_at)
app_state(key PRIMARY KEY, value, updated_at)
schema_migrations(version PRIMARY KEY, applied_at)
```

Timestamps are timezone-aware UTC ISO-8601 strings. Revoked peers are retained for audit and history;
their `ip_allocations` rows are deleted in the same transaction so the address is immediately
reusable. `ip_allocations` has a primary key on `ip`, a uniqueness constraint on
`(peer_id, family)`, and a cascading foreign key to `peers`. Active allocations, not the columns on
`peers`, are the authority for address conflicts.

## How address allocation works

For an IPv4 pool `10.8.0.0/24`:

- `10.8.0.0` is the network address and is never allocated.
- `10.8.0.1` is the server address and is never allocated.
- `10.8.0.255` is the broadcast address and is never allocated.
- Peers receive the lowest free address from `10.8.0.2` through `10.8.0.254`, for a capacity of 253.

The allocator reads active `ip_allocations` rows inside a `BEGIN IMMEDIATE` transaction, picks the
lowest free value, and inserts the peer plus its allocation rows before commit. A collision with a
concurrent writer raises the uniqueness constraint, rolls back, and retries a bounded number of
times. Revoking a peer deletes its allocation in the same transaction, so the freed address is chosen
again before any higher address. IPv6 behaves the same over the optional ULA pool, with the network
and server addresses excluded. Exhaustion raises a typed error that the bot reports without creating
a partial peer.

## Key management and encryption at rest

WireGuard keys are generated as 32 random bytes, clamped using the X25519 rules, and encoded as
standard base64. The public key is derived with X25519 from the clamped private key. Preshared keys
are independent 32-byte random values. No key is reused between peers or rotations.

Private and preshared keys are encrypted with Fernet using `WG_SECRET_KEY` before they reach SQLite.
The database therefore does not contain usable client credentials, and logs never receive key
material. Client profiles are rendered on demand from the encrypted records, which means a backup of
the database is only useful together with the encryption key. Rotation replaces all three key values
and resets the peer's handshake counters.

A production start refuses to proceed when `WG_SECRET_KEY` or `WG_SERVER_PRIVATE_KEY` is missing or
malformed. There is no unencrypted fallback.

## WireGuard synchronization safety

The sync path is deliberately conservative:

1. Load active peers, decrypt their preshared keys, and render the entire desired server config.
2. Write the file to `WG_STATE_DIR` with mode `0600` using a temporary file, `fsync`, and
   `os.replace`; the parent directory is tightened to `0700`.
3. Run `wg-quick strip` to remove wg-quick-only keys such as `Address`, then apply the stripped
   file with `wg syncconf` through an argv array. `shell=True` is never used.
4. Read `wg show <iface> dump`, verify the interface public key matches the configured server key,
   map peer statistics by public key, and update the database atomically.
5. Leave peer rows untouched if any command fails. The pending flag remains set and the scheduler
   retries on its next pass.

Disabled and revoked peers are omitted from the generated configuration. The server interface itself
is managed as the `[Interface]` section and is never treated as a removable peer. Unknown public keys
reported by the interface are logged and counted, not deleted. Missing configured peers are reported
in the sync result without rewriting their rows, so operators can investigate instead of silently
losing state.

## Guest passes and expiry

A guest is an ordinary peer with `is_guest = 1` and a required `expires_at` timestamp. The scheduler
runs every `SYNC_INTERVAL_SECONDS` seconds and:

1. Queries active guests whose `expires_at` is at or before the current UTC time.
2. Revokes each one in a transaction, deletes its allocation, and writes a `guest.expire` audit row.
3. Applies the desired interface state.
4. Sends a direct message to the owner when Telegram accepts it.

Expiry is persisted, so a restart before the deadline still expires the guest on the next pass. The
revocation transaction is conditional on `revoked_at IS NULL`, which makes duplicate scheduler runs
and restarts idempotent: no duplicate audit rows, no duplicate notifications, and no address churn.

## Security model

- **Allowlist first.** Messages and callback queries are rejected before filters and handlers unless
  the sender id is in `ALLOWED_USER_IDS`. Channel posts and bot senders have no path in.
- **Roles from configuration.** Administrator status is computed by the middleware from
  `ADMIN_USER_IDS`/`OWNER_ID`. It is never read from a callback payload.
- **Ownership on every action.** The service re-checks the peer owner for detail, profile, rotation,
  toggle, and revoke operations. A forged `peer_id` cannot cross user boundaries.
- **Destructive confirmation.** Revocation requires a second callback and is idempotent. Rotations
  and disable/enable changes are audit-logged with the acting Telegram id.
- **Key handling.** Private and preshared keys are encrypted at rest, excluded from logs and audit
  details, and only delivered as protected Telegram content to the authorized caller.
- **Input safety.** Peer names are normalized and restricted; configuration values are validated as
  single-line keys, addresses, networks, and endpoints. SQL statements are parameterized.
- **Command safety.** Interface names and config paths are validated, commands are argv arrays with
  timeouts, and temp files are mode `0600`.
- **Message safety.** Names and display values are HTML-escaped and responses are clipped to
  Telegram's length limit.

The bot does not implement a second factor beyond the allowlist and administrator roles. Protect the
Telegram account and the bot token accordingly.

## Deployment notes

- Run one bot process per interface and database. Telegram long polling and SQLite writes assume a
  single active instance.
- The service account needs `CAP_NET_ADMIN` for `wg syncconf`. Prefer a dedicated systemd unit with
  `User=wireguard-manager`, `AmbientCapabilities=CAP_NET_ADMIN`, and
  `CapabilityBoundingSet=CAP_NET_ADMIN` instead of running as root.
- Assign the server address to the interface outside the bot. The generated server config includes
  it for completeness, but `wg syncconf` only applies WireGuard-level settings.
- Back up the SQLite database and `WG_SECRET_KEY` together. Without the key, existing client profiles
  cannot be rendered again.
- Rotate `WG_SECRET_KEY` only with a deliberate re-encryption procedure; the code does not silently
  rewrite ciphertexts when the key changes.
- Keep `WG_DRY_RUN=false` in production. Dry-run is explicit, applies nothing, and reports no
  interface statistics.
- The compose file uses host networking because the process must reach the host's WireGuard
  interface. Do not add `privileged: true`; the single capability is sufficient.
- Put the bot in a private chat with each member. Profile documents and QR codes are always sent to
  the caller's private chat, even when a command is issued in a group; group members still see the
  short summary message that contains no key material.

## Project layout

```
config.py                  Environment parsing, validation, runtime checks
main.py                    CLI, structured logging, polling, startup and shutdown
bot/
  factory.py               Bot and dispatcher construction, setMyCommands, error handler
  middlewares.py           Allowlist authentication middleware
  states.py                NewPeerFlow and GuestFlow states
  keyboards.py             CallbackData contracts and inline keyboards
  formatting.py            HTML-safe, human-readable status and traffic text
  peer_admin.py            Ownership, allocation, encryption, lifecycle, audit
  context.py               Dependency container
  handlers/                Start, peers, guest, stats, and fallback routers
db/
  schema.sql               WAL-compatible schema with constraints and indexes
  models.py                Pydantic input models and domain records
  store.py                 Transactional async repository
scheduler/jobs.py          Guest expiry and reconciliation scheduler
wg/
  key_and_ipam.py           X25519 keys, preshared keys, IPv4/IPv6 allocator
  crypto.py                 Fernet secret box
  config_renderer.py        Strict client profile parser/renderer and server config
  qr.py                     Error-correction-M black-and-white QR rendering
  driver.py                 Abstract, shell, and dry-run WireGuard adapters
  interface_sync.py         Render, apply, dump parsing, reconciliation
tests/                      Offline unit and dispatch tests
```

## Testing

```bash
make test
make lint
python -m pytest -q tests/test_bot_flows.py
```

The suite runs fully offline. It uses real `aiogram.types.Update`, `Message`, `CallbackQuery`, and
inline keyboard models, dispatches them through a real `Dispatcher`, and replaces the Bot API session
with a recording transport. Store fixtures use temporary SQLite databases. WireGuard subprocesses are
replaced with recording processes, and QR codes are decoded with OpenCV to compare the exact payload.
No test needs root, Docker, a real interface, network access, or a live token. There are no skipped,
conditional, or expected-failure tests.

Coverage includes:

- key lengths, clamping, RFC 7748 public-key derivation, uniqueness, and Fernet tamper rejection;
- normal, colliding, reused, exhausted, concurrent, IPv4, and IPv6 allocation;
- profile rendering, required fields, duplicate keys, injection attempts, and filename sanitization;
- QR decode equality, contrast, quiet zone, and invalid payloads;
- WAL, foreign keys, transactions, pagination, rotation, revocation, audit, and guest queries;
- driver argv hygiene, strip-then-sync, command failure, timeout, and path escape rejection;
- sync success, dump parsing, unknown peers, wrong server key, and no-mutation failure paths;
- authentication rejection, peer creation FSM, pagination, ownership denial, revoke confirmation,
  rotation, toggling, guest creation, stats, cancellation, stale callbacks, and error handling;
- scheduled expiry, persistence across a store restart, idempotency, notifications, and dry-run;
- environment parsing, runtime refusal, CLI check mode, and service wiring.

### Continuous integration

`.github/workflows/ci.yml` installs the project with development dependencies on Python 3.11 and
3.12, runs `ruff check .`, and runs the full pytest suite. The same commands work locally:

```bash
python -m ruff check .
python -m pytest -q
```

## Design decisions

- **One service layer for peer changes.** Handlers stay thin and cannot forget an ownership check,
  audit row, or pending-sync flag because those live in `PeerAdminService`.
- **Desired state, not patch state.** The server config is regenerated from active database rows every
  cycle. This makes revocation, restart recovery, and drift detection straightforward.
- **Encrypted columns over a separate secret store.** A single SQLite file remains easy to back up,
  while Fernet keeps private keys unreadable without the environment key.
- **Lowest-free allocation over random allocation.** Reuse is predictable, exhausted pools are
  obvious, and tests can assert exact addresses.
- **Explicit dry-run.** Development can render and validate configuration without touching the host,
  but the driver returns no dump and no peer counts, so it cannot masquerade as an installed peer.
- **Argument arrays with timeouts.** Every external command is a list, validated, and bounded. This is
  less convenient than shell strings and deliberately so.

## Limitations

- One WireGuard interface and one bot process per database.
- The bot does not create interfaces, assign the server address, or configure firewall/NAT rules.
- No web dashboard, TOTP, or per-peer bandwidth policy.
- Guest expiry is checked at the scheduler interval, so access can outlive `expires_at` by up to one
  interval.
- IPv6 is optional and must be a ULA pool; global IPv6 allocation is not implemented.
- Telegram account or bot-token compromise is outside the application's control.
- The audit log is local and does not ship to an external SIEM.

## License

MIT. See [LICENSE](LICENSE).
