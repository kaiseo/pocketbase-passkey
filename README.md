# 🔐 PocketBase Passkey (WebAuthn)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![NPM Version](https://img.shields.io/npm/v/pocketbase-passkey.svg)](https://www.npmjs.com/package/pocketbase-passkey)
[![Docker Image](https://img.shields.io/badge/docker-ready-blue.svg)](./docker-compose.yml)

A professional, drop-in solution for integrating **Passkey (WebAuthn)** authentication into **PocketBase**. This project provides a secure Go-based backend implementation and a developer-friendly TypeScript SDK for modern biometric login (Face ID, Touch ID, Windows Hello).

## 🏗️ Architecture

The flow involves a seamless interaction between your web application, the Passkey Go server (extending PocketBase), and the browser's native WebAuthn API.

```mermaid
sequenceDiagram
    participant B as Browser (SDK)
    participant S as Go Server (PocketBase)
    participant PB as PocketBase DB

    rect rgb(240, 248, 255)
    Note over B,PB: Registration Flow
    B->>S: POST /register/begin {userId}
    S->>PB: Fetch User Record
    S->>B: Registration Options (Challenge)
    B->>B: Browser Biometric Prompt
    B->>S: POST /register/finish {userId, credential}
    S->>PB: Save Passkey Credentials
    S->>B: {status: "registered"}
    end

    rect rgb(255, 245, 238)
    Note over B,PB: Authentication Flow
    B->>S: POST /login/begin {userId}
    S->>PB: Fetch User Credentials
    S->>B: Login Options (Challenge)
    B->>B: Browser Biometric Prompt
    B->>S: POST /login/finish {userId, signature}
    S->>PB: Verify Signature & Update Counter
    S->>B: {token: JWT, record: User}
    end
```

## 🚀 Features

- **✅ One-Click Auth**: High-level SDK methods `register()` and `login()` handle the entire WebAuthn complexity.
- **🔒 Production Hardened**: Support for `RPID` environment variables, session challenge TTL (5min), and body-based user identification.
- **📦 PocketBase Integration**: Automatically stays in sync with the official PocketBase JavaScript SDK's `authStore`.
- **🐳 Dockerized**: Single-command deployment using Docker Compose.

## 🛠️ Prerequisites

- **Go**: 1.27+
- **Node.js**: 18+
- **PocketBase**: v0.40.6 (pinned in server/go.mod)

## 🏁 Quick Start

```bash
git clone https://github.com/kaiseo/pocketbase-passkey.git
cd pocketbase-passkey
docker compose -f compose.local.yaml up --build -d
```

> [!TIP]
> Use **http://localhost:8090** (not the numeric IP). This builds the checkout and binds only to loopback. Demo data is temporary and disappears when the container stops. Use test accounts only.

Run `docker compose -f compose.local.yaml logs pocketbase` locally to find the initial admin setup link. Keep that link private. Complete the [PocketBase setup](#4-pocketbase-setup), create a test user and use its record ID in the demo. Stop with `docker compose -f compose.local.yaml down`.

### 2. Manual Setup

```bash
cd server
go build -o pocketbase-passkey main.go passkey.go
./pocketbase-passkey serve
```

The Go server automatically serves the frontend from the `server/pb_public` directory on port `8090`.

**SDK (NPM)**

```bash
npm install pocketbase-passkey
```

For manual local testing set `PASSKEY_RPID=localhost` and `PASSKEY_RP_ORIGINS=http://localhost:8090` before starting the server.

## 🚢 Production Deployment

### 1. The Docker Way (Recommended)

The default production template pulls an image, not the checked-out source. Replace its example domain and origin, review port exposure, and pin a tested image before use. Back up persistent data first. Never use the disposable local configuration in production.

```bash
docker compose -f docker-compose.yml up -d
```

### 2. Required Environment Variables

Ensure these are set in your production environment (e.g., in `docker-compose.yml` or your CI/CD):

- `PASSKEY_RPID`: Your domain (e.g. `auth.example.com`).
- `PASSKEY_RP_ORIGINS`: Your full app URL (e.g. `https://auth.example.com`).

### 3. HTTPS & Reverse Proxy

**WebAuthn requires HTTPS.** We recommend using **Caddy** as it handles SSL automatically:

```caddyfile
auth.example.com {
    reverse_proxy localhost:8090
}
```

### 4. PocketBase Setup

1. Access the Admin UI at `https://your-domain/_/`.
2. Create your initial admin account.
3. Ensure the `users` collection has a `passkey_credentials` field (JSON type).

Mark the field hidden and restrict writes to trusted server code. If storage is missing or the wrong type, passkey requests return 503 before a browser prompt. Finish setup before using the demo.

### Local browser test

With Node 24+, Chrome and Go 1.27, run from the repository root:

```bash
(cd sdk && npm ci && npm run build)
npm ci --prefix tests --ignore-scripts
(cd server && go build -o pocketbase-passkey .)
node tests/flow.mjs ./server/pocketbase-passkey
```

Set `CHROME_BIN` to your Chrome executable outside macOS. Leave port 19548 free. The test uses a disposable database and Chrome virtual authenticator. It checks registration, login and token refresh before and after a restart. To check upgrades, append the path to a trusted older server binary as the second argument. The old binary registers the passkey; the new one must accept it on the same data. For v0.36.6 build the old binary with Go 1.25.6. This does not test hardware or migrate live data.

## 🛠️ Maintenance

### Automated Updates

This project is configured with **GitHub Dependabot**. It will automatically check for security updates and new releases of **PocketBase** and other dependencies every week, opening a Pull Request for your review.

### Manual Updates

To manually update the PocketBase core to the latest version:

```bash
cd server
go get github.com/pocketbase/pocketbase@latest
go mod tidy
go build -o pocketbase-passkey main.go passkey.go
```

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
