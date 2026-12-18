# vaultwarden-mcp

[![Go Version](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![MCP](https://img.shields.io/badge/MCP-Official%20Go%20SDK-5A67D8)](https://github.com/modelcontextprotocol/go-sdk)
[![Docker](https://img.shields.io/badge/Docker-Distroless%20Non--Root-2496ED?logo=docker&logoColor=white)](./Dockerfile)

A zero-knowledge, enterprise-grade **Model Context Protocol (MCP)** server for [Vaultwarden](https://github.com/dani-garcia/vaultwarden) written in pure Go.

`vaultwarden-mcp` connects directly to Vaultwarden's REST and Identity APIs and performs all key derivation, encryption, and decryption locally in memory—with **no Bitwarden CLI (`bw`), no Node.js runtime, and no plaintext disk storage**.

---

## Table of Contents

- [Architecture & Security Model](#architecture--security-model)
- [Quick Start](#quick-start)
  - [1. Docker Compose (Enterprise HTTP Mode)](#1-docker-compose-enterprise-http-mode)
  - [2. Docker `stdio` Mode (Local MCP Clients)](#2-docker-stdio-mode-local-mcp-clients)
  - [3. Local Go Build](#3-local-go-build)
- [Configuration Reference](#configuration-reference)
- [MCP Tool Catalog (21 Tools)](#mcp-tool-catalog-21-tools)
- [HTTP Endpoints & Operations](#http-endpoints--operations)
- [Development & Verification](#development--verification)

---

## Architecture & Security Model

```text
┌────────────────────┐   stdio or HTTPS/Bearer   ┌───────────────────────┐   HTTPS (TLS >= 1.2)   ┌────────────────────┐
│  MCP Client / IDE  │ ────────────────────────► │    vaultwarden-mcp    │ ─────────────────────► │ Vaultwarden Server │
│ (Claude / Cursor)  │ ◄──────────────────────── │ (In-Memory Zero-Know) │ ◄───────────────────── │   (/identity,/api) │
└────────────────────┘     Plaintext JSON-RPC    └───────────────────────┘    Encrypted Ciphers   └────────────────────┘
```

### Security Controls

| Control | Implementation |
| --- | --- |
| **Zero-Knowledge Crypto** | Pure-Go **PBKDF2-SHA256** and **Argon2id** master key derivation (bounded against resource exhaustion), **HKDF-Expand** key stretching, **AES-256-CBC + HMAC-SHA256** (Encrypt-then-MAC with `hmac.Equal`), and **RSA-OAEP** (SHA-1 / SHA-256) for organization keys. |
| **Memory Hygiene** | Symmetric keys, derived master keys, and access tokens are zeroed from memory on `Close()` and via `defer` after key operations. |
| **Fail-Closed HTTP Auth** | `http` transport requires `MCP_HTTP_BEARER_TOKEN` at startup and validates requests with `subtle.ConstantTimeCompare`. |
| **No-Cache Responses** | HTTP responses include `Cache-Control: no-store`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`. |
| **Secret-Free Audit Logs** | Structured JSON logs (`slog` to `stderr`) record only `tool`, `duration_ms`, `status`, and `error`—never passwords, tokens, keys, or decrypted payloads. |
| **Path & Destructive Guards** | Resource IDs are validated against path-segment traversal (`.`, `..`, `/`, `\`, `?`, `#`). Destructive tools can be disabled globally via `VW_ALLOW_DESTRUCTIVE=false`. |
| **Hardened Container** | Multi-stage build into `gcr.io/distroless/static-debian12:nonroot` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and a built-in `-healthcheck` binary probe. |

---

## Quick Start

### 1. Docker Compose (Enterprise HTTP Mode)

1. Create your environment file from the template:
   ```bash
   cp .env.example .env
   ```
2. Set `VW_BASE_URL`, your Vaultwarden credentials (`VW_CLIENT_ID` + `VW_CLIENT_SECRET` + `VW_MASTER_PASSWORD`, or `VW_EMAIL` + `VW_PASSWORD`), and generate a strong Bearer token:
   ```bash
   openssl rand -hex 32
   ```
3. Build and start the service:
   ```bash
   docker compose up -d --build
   ```
4. Verify health and Vaultwarden readiness:
   ```bash
   curl -s http://127.0.0.1:8080/healthz
   curl -s http://127.0.0.1:8080/readyz
   ```

The Streamable HTTP MCP endpoint listens on `http://127.0.0.1:8080/mcp` and requires `Authorization: Bearer <MCP_HTTP_BEARER_TOKEN>`. Place behind a TLS-terminating reverse proxy (Nginx, Caddy, Traefik, or Ingress) for remote access.

### 2. Docker `stdio` Mode (Local MCP Clients)

Build the image once:
```bash
docker build -t vaultwarden-mcp:latest .
```

Add to your MCP client configuration (Claude Desktop, Cursor, Antigravity, etc.):
```json
{
  "mcpServers": {
    "vaultwarden": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "MCP_TRANSPORT=stdio",
        "-e", "VW_BASE_URL=https://vault.example.com",
        "-e", "VW_CLIENT_ID=user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
        "-e", "VW_CLIENT_SECRET=your_client_secret",
        "-e", "VW_MASTER_PASSWORD=your_master_password",
        "vaultwarden-mcp:latest"
      ]
    }
  }
}
```

### 3. Local Go Build

```bash
git clone https://github.com/gravityonee/vaultwarden-mcp.git
cd vaultwarden-mcp
go build -trimpath -o vaultwarden-mcp ./cmd/vaultwarden-mcp
```

---

## Configuration Reference

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `VW_BASE_URL` | Yes | — | Vaultwarden base URL (`http://` or `https://`) |
| `VW_CLIENT_ID` | Auth A | — | API key `client_id` (`user.xxx`) |
| `VW_CLIENT_SECRET` | Auth A | — | API key `client_secret` |
| `VW_MASTER_PASSWORD` | Auth A | — | Master password used to decrypt vault keys |
| `VW_EMAIL` | Auth B | — | Account email (when not using API key) |
| `VW_PASSWORD` | Auth B | — | Account master password (when not using API key) |
| `VW_DEVICE_ID` | No | random UUIDv4 | Persistent device identifier sent to `/identity/connect/token` |
| `MCP_TRANSPORT` | No | `stdio` | Transport mode: `stdio` or `http` |
| `MCP_HTTP_ADDR` | No | `:8080` | Bind address for `http` mode |
| `MCP_HTTP_BEARER_TOKEN` | Yes (`http`) | — | Required Bearer token for `/mcp` in `http` mode |
| `MCP_HTTP_ALLOW_UNAUTHENTICATED` | No | `false` | Bypass Bearer auth (`true` for trusted local testing only) |
| `VW_ALLOW_DESTRUCTIVE` | No | `true` | Set `false` to block `delete_cipher`, `delete_folder`, `delete_send` |
| `VW_TLS_INSECURE_SKIP_VERIFY` | No | `false` | Skip TLS certificate verification (not recommended in production) |
| `VW_TIMEOUT_SECONDS` | No | `30` | HTTP request timeout to Vaultwarden |
| `LOG_LEVEL` | No | `info` | Structured log level: `debug`, `info`, `warn`, `error` |

---

## MCP Tool Catalog (21 Tools)

### Vault & Sync
- `vault_status` — Connection status, user email/ID, item counts, and last sync timestamp (no secrets).
- `vault_sync` — Force a full `/api/sync` refresh and key unlock.

### Ciphers (Login, Secure Note, Card, Identity, SSH Key)
- `list_ciphers` — Search and filter items (`query`, `folder_id`, `organization_id`, `collection_id`, `type`, `favorites_only`, `include_deleted`); returns non-secret summaries.
- `get_cipher` — Retrieve and decrypt a full cipher by `id`, including password, TOTP secret, notes, custom fields, and `password_history`.
- `create_cipher` — Encrypt and create a personal or organization cipher.
- `update_cipher` — Encrypt and replace an existing cipher by `id` (call `get_cipher` first to preserve existing fields).
- `delete_cipher` — Soft-delete to trash, or permanently delete when `permanent=true`.
- `restore_cipher` — Restore a soft-deleted cipher from trash.
- `update_cipher_collections` — Update collection assignments for an organization cipher.
- `share_cipher` — Move and re-encrypt a personal cipher into an organization and assign collections.

### Folders
- `list_folders` — List all decrypted folders.
- `create_folder` — Create an encrypted folder.
- `update_folder` — Rename an existing folder.
- `delete_folder` — Delete a folder by `id` (items become unfoldered).

### Organizations & Collections
- `list_organizations` — List organizations the authenticated user belongs to.
- `list_collections` — List decrypted collections (optionally filtered by `organization_id`).

### Sends
- `list_sends` — List all decrypted Vaultwarden Sends.
- `create_text_send` — Create an encrypted text Send (`name`, `text`, `notes`, `max_access_count`, `delete_after_hours`).
- `delete_send` — Delete a Send by `id`.

### Security Utilities
- `generate_password` — Generate a CSPRNG password (`length`, `upper`, `lower`, `digits`, `symbols`).
- `generate_totp` — Compute the current RFC 6238 TOTP code from a `cipher_id` or raw base32 secret / `otpauth://` URI.

---

## HTTP Endpoints & Operations

When `MCP_TRANSPORT=http`:

- `POST /mcp`, `GET /mcp` — Streamable HTTP MCP endpoint (`Authorization: Bearer <token>`, `1 MiB` max request body).
- `GET /healthz` — Liveness probe (`200 OK`). Also invoked internally by `vaultwarden-mcp -healthcheck` for distroless container `HEALTHCHECK`.
- `GET /readyz` — Readiness probe (`200 OK` when synced with Vaultwarden, `503 Service Unavailable` otherwise).

---

## Development & Verification

```bash
go vet ./...
go test ./...
```

---

## Repository Layout

```text
cmd/vaultwarden-mcp/   # Entrypoint, stdio & hardened HTTP server, healthcheck
internal/config/       # Environment loading and fail-closed validation
internal/crypto/       # KDF, HKDF, AES-CBC+HMAC, RSA-OAEP, TOTP, CSPRNG
internal/mcpserver/    # MCP tool definitions, validation, and slog audit logs
internal/vaultwarden/  # Vaultwarden REST client, token refresh, sync cache
Dockerfile             # Multi-stage static Go build -> distroless nonroot
docker-compose.yml     # Hardened container deployment
```
