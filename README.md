# GoMTProxy

A multi-user Telegram MTProto proxy written in Go with a REST API for user management and per-user bandwidth tracking.

## Features

- **MTProto Proxy Protocol** — Fake TLS (ee-prefix) and obfuscated2 (dd-prefix) support
- **Multi-User** — Each user gets their own secret; users can be added/removed at runtime
- **REST API** — Full CRUD for users, bandwidth stats, and server status
- **Bandwidth Tracking** — Real-time per-user upload/download byte counters
- **Telegram Links** — Auto-generated `tg://proxy?...` links for easy client setup
- **JSON Persistence** — User data saved to disk, survives restarts
- **Bearer Token Auth** — Optional API key protection
- **Graceful Shutdown** — Clean connection draining on SIGINT/SIGTERM

## Building

```bash
go build -o gomtproxy ./cmd/mtproxy/
```

## Quick Start

```bash
# Start the proxy (use a non-privileged port for testing)
./gomtproxy \
  -proxy-addr 0.0.0.0:8443 \
  -api-addr 127.0.0.1:8080 \
  -proxy-host your.server.com \
  -proxy-port 8443 \
  -api-key mysecretkey \
  -domain www.google.com \
  -debug

# Add a user
curl -s -X POST http://localhost:8080/api/users \
  -H "Authorization: Bearer mysecretkey" \
  -H "Content-Type: application/json" \
  -d '{"name": "alice"}' | jq .

# Share the returned "link" field with the user — they paste it into Telegram
```

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-proxy-addr` | `0.0.0.0:443` | TCP address the proxy listens on |
| `-api-addr` | `127.0.0.1:8080` | HTTP address the REST API listens on |
| `-users-file` | `users.json` | Path to the JSON file for user persistence |
| `-api-key` | *(empty)* | Bearer token for API auth. Empty = no auth |
| `-proxy-host` | `127.0.0.1` | Public hostname/IP used in `tg://proxy` links |
| `-proxy-port` | `443` | Public port used in `tg://proxy` links |
| `-domain` | `www.google.com` | Default SNI domain for fake TLS secrets |
| `-max-conns` | `4096` | Maximum concurrent proxy connections |
| `-debug` | `false` | Enable debug-level logging |

## REST API

All endpoints return JSON. If `-api-key` is set, every request must include:

```
Authorization: Bearer <api-key>
```

### Server Status

#### `GET /api/status`

Returns server uptime and aggregate statistics.

**Response:**

```json
{
  "status": "running",
  "stats": {
    "uptime": "2h35m12s",
    "total_bytes_uploaded": 1048576,
    "total_bytes_downloaded": 5242880,
    "total_connections": 42,
    "active_connections": 3,
    "user_count": 5
  }
}
```

---

### Users

#### `POST /api/users`

Create a new user with a randomly generated secret.

**Request:**

```json
{
  "name": "alice",
  "domain": "www.google.com"
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `name` | yes | Display name for the user |
| `domain` | no | SNI domain for fake TLS. Defaults to `-domain` flag value |

**Response (201):**

```json
{
  "id": "a1b2c3d4e5f67890",
  "name": "alice",
  "secret": "ee1234567890abcdef1234567890abcdef7777772e676f6f676c652e636f6d",
  "link": "tg://proxy?server=your.server.com&port=8443&secret=ee1234...636f6d",
  "created_at": "2026-03-12T10:30:00Z",
  "enabled": true
}
```

The `link` field is a ready-to-use Telegram proxy link. Share it with the user — they can tap/click it to configure the proxy in their Telegram client.

---

#### `GET /api/users`

List all users with their current bandwidth stats.

**Response (200):**

```json
[
  {
    "id": "a1b2c3d4e5f67890",
    "name": "alice",
    "secret": "ee1234...636f6d",
    "link": "tg://proxy?server=...",
    "created_at": "2026-03-12T10:30:00Z",
    "enabled": true,
    "stats": {
      "user_id": "a1b2c3d4e5f67890",
      "user_name": "alice",
      "bytes_uploaded": 524288,
      "bytes_downloaded": 2097152,
      "total_connections": 12,
      "active_connections": 1
    }
  }
]
```

---

#### `GET /api/users/{id}`

Get a single user with stats.

**Response (200):** Same shape as a single element from the list endpoint.

**Response (404):**

```json
{
  "error": "user not found"
}
```

---

#### `DELETE /api/users/{id}`

Remove a user. Their secret is immediately invalidated — new connections with that secret will be rejected.

**Response (200):**

```json
{
  "message": "user deleted"
}
```

---

#### `GET /api/users/{id}/stats`

Get bandwidth stats for a specific user.

**Response (200):**

```json
{
  "user_id": "a1b2c3d4e5f67890",
  "user_name": "alice",
  "bytes_uploaded": 524288,
  "bytes_downloaded": 2097152,
  "total_connections": 12,
  "active_connections": 1
}
```

| Field | Description |
|-------|-------------|
| `bytes_uploaded` | Total bytes from Telegram client → Telegram servers |
| `bytes_downloaded` | Total bytes from Telegram servers → Telegram client |
| `total_connections` | Lifetime connection count since last reset |
| `active_connections` | Currently open connections |

---

#### `POST /api/users/{id}/stats/reset`

Reset a user's bandwidth counters to zero.

**Response (200):**

```json
{
  "message": "stats reset"
}
```

## Architecture

```
cmd/mtproxy/main.go              Entry point, flag parsing, wiring, signal handling

internal/proxy/
  server.go                       TCP listener, connection handler, multi-user matching
  faketls.go                      Fake TLS handshake (ClientHello/ServerHello) + record framing
  obfuscated2.go                  Obfuscated2 64-byte header, AES-CTR stream wrapper
  crypto.go                       AES-256-CTR creation, SHA-256 key derivation
  relay.go                        Bidirectional io.Copy between client and Telegram DC
  dc.go                           Hardcoded Telegram data center IP addresses

internal/api/
  server.go                       HTTP server, middleware (auth, logging, recovery)
  handlers.go                     REST endpoint handlers

internal/user/
  manager.go                      Thread-safe user store, JSON persistence
  user.go                         User model

internal/stats/
  tracker.go                      Per-user atomic counters, server-wide aggregates

pkg/secret/
  secret.go                       Secret parsing (dd/ee prefix), generation, hex encoding
```

## How It Works

### Connection Flow

```
Telegram Client
      │
      ▼
┌─────────────┐    1. Client connects with a secret
│  TCP Accept  │
└──────┬──────┘
       │
       ▼
┌─────────────┐    2. First byte = 0x16?
│  Detect TLS  │       Yes → Fake TLS path
└──────┬──────┘       No  → Raw obfuscated2 path
       │
       ▼
┌─────────────┐    3. Try each user's secret until one validates
│  Match User  │       Fake TLS: HMAC-SHA256 over ClientHello
└──────┬──────┘       Obfuscated2: trial-decrypt header tail
       │
       ▼
┌─────────────┐    4. Derive AES-CTR keys, wrap connection
│  Handshake   │
└──────┬──────┘
       │
       ▼
┌─────────────┐    5. Connect to Telegram DC, perform outgoing
│  DC Connect  │       obfuscated2 handshake
└──────┬──────┘
       │
       ▼
┌─────────────┐    6. Bidirectional relay, track bytes per user
│    Relay     │
└─────────────┘
```

### Fake TLS (ee-prefix secrets)

Traffic looks like standard HTTPS to network observers:

1. Client sends a real-looking TLS ClientHello. The 32-byte Random field contains an HMAC proving knowledge of the shared secret, plus a timestamp to prevent replay.
2. Proxy validates the HMAC against each user's secret. On match, it replies with a synthetic ServerHello + ChangeCipherSpec + ApplicationData.
3. All subsequent data is wrapped in TLS Application Data records (type `0x17`). Inside this framing, the standard obfuscated2 protocol operates.

### Obfuscated2 (dd-prefix secrets)

1. Client sends a 64-byte random-looking header.
2. Bytes `[8:40]` are the AES key material, `[40:56]` the IV.
3. The proxy mixes in the shared secret: `key = SHA256(header_key || secret)`.
4. Decrypting bytes `[56:60]` must yield `0xdddddddd` (padded intermediate protocol marker).
5. Bytes `[60:62]` encode the target Telegram DC as int16.

### Multi-User Matching

The proxy doesn't know which user is connecting until it validates the handshake. It iterates through all enabled users' secrets:

- **Fake TLS**: computes `HMAC-SHA256(secret, ClientHello_with_zeroed_random)` and checks if XOR with the original Random produces 28 zero bytes + valid timestamp.
- **Obfuscated2**: computes `SHA256(header[8:40] || secret)` and trial-decrypts `header[56:60]` to check for `0xdddddddd`.

This is O(n) in the number of users but sub-millisecond for up to hundreds of users.

## Deployment

### Systemd Service

```ini
[Unit]
Description=GoMTProxy Telegram Proxy
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/gomtproxy \
  -proxy-addr 0.0.0.0:443 \
  -api-addr 127.0.0.1:8080 \
  -proxy-host your.server.com \
  -proxy-port 443 \
  -api-key your-secret-api-key \
  -domain www.google.com \
  -users-file /var/lib/gomtproxy/users.json
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

### Docker

```dockerfile
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN go build -o /gomtproxy ./cmd/mtproxy/

FROM alpine:3.19
COPY --from=build /gomtproxy /usr/local/bin/gomtproxy
EXPOSE 443 8080
ENTRYPOINT ["gomtproxy"]
```

```bash
docker build -t gomtproxy .
docker run -d \
  -p 443:443 -p 8080:8080 \
  -v ./data:/data \
  gomtproxy \
  -proxy-host your.server.com \
  -users-file /data/users.json \
  -api-key your-secret-api-key
```

### Production Notes

- **Port 443** is recommended for the proxy — fake TLS traffic on port 443 is indistinguishable from normal HTTPS.
- **API on localhost only** — The API defaults to `127.0.0.1:8080` and should not be exposed publicly. Use an SSH tunnel or reverse proxy with TLS if you need remote access.
- **Set `-api-key`** — Without it, anyone who can reach the API port can add/remove users.
- **File descriptor limit** — Increase `ulimit -n` for high connection counts. Each proxied connection uses 2 file descriptors (client + Telegram DC).
- **Stats are ephemeral** — Bandwidth counters reset on restart. User accounts persist in the JSON file.

## Supported Telegram DCs

| DC | Address |
|----|---------|
| 1 | 149.154.175.50:443 |
| 2 | 149.154.167.51:443 |
| 3 | 149.154.175.100:443 |
| 4 | 149.154.167.91:443 |
| 5 | 149.154.171.5:443 |

## License

MIT
