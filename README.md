# Unified Authentication System (Prototype 1)

> **The new version is in [`provider/`](provider/):** a standard OpenID Connect provider in TypeScript, built from this prototype's lessons. It runs at https://auth.rekeyed.duckdns.org, passes the OpenID Foundation's Basic OP conformance tests, and has passkeys and a [stolen-token demo](https://auth.rekeyed.duckdns.org/demo).

## Overview

Prototype 1 is a production-inspired blueprint for **Centralized Authentication (SSO)**, **Distributed Authorization (RBAC)**, and **Refresh Token Rotation (RTR)**.

### Technology Stack
- **Central Identity Provider (IdP)**: Node.js + Express
- **Edge Microservices**: Shopping, Prime, and Music Services (Node.js + Express)
- **Database**: PostgreSQL (session store, users table, authorization codes)
- **Frontends**: React + Vite SPA clients
- **Token Security**: RS256 Signed JWTs (verified via JWKS endpoint)
- **Infrastructure**: Docker & Docker Compose

---

## System Architecture

```
                    ┌────────────────────────┐
                    │    Browser/Frontend    │
                    └──────────┬─────────────┘
                               │
            Public SSO Flow    │   Internal Key Verification
       ┌───────────────────────┼────────────────────────┐
       │ (CORS, HttpOnly Cookies)                       │ (RS256 JWKS)
       ▼                                                ▼
┌──────────────┐          Central Session          ┌──────────────┐
│  Identity    │◄─────────────────────────────────►│  PostgreSQL  │
│  Provider    │        (pg connection pool)       │  Database    │
│    (IDP)     │                                   └──────────────┘
└──────────────┘                                          ▲
       ▲                                                  │
       │ Authorization Code Exchange                      │
       └───────────────────────────────────┐              │ ON DELETE
                                           │              │ CASCADE
┌──────────────────┬──────────────────┬────▼─────────────┐│
│  Prime Service   │  Music Service   │ Shopping Service ││
│  (Port 3002)     │  (Port 3003)     │   (Port 3001)    ││
└──────────────────┴──────────────────┴──────────────────┘┴
```

---

## Authentication & Security Mechanics

### 1. Centralized Single Sign-On (SSO) Flow
1. **Challenge**: An unauthenticated user navigates to an edge service (e.g. Shopping `/api/me`).
2. **Redirect**: The service detects token absence and responds with `401 Unauthorized` and a `loginUrl` directing the browser to the IDP.
3. **Authentication**: The user logs in at the IDP (via form credentials). Upon success, the IDP:
   - Sets a secure, HttpOnly central session cookie (`idp_session`) in the browser.
   - Generates an authorization code and redirects the browser back to the service callback.
4. **Exchange**: The service exchanges the authorization code with the IDP over a secure backchannel (`/oauth/token`) for an RS256 JWT access token.
5. **Local Session**: The service sets the access token as a local HttpOnly cookie (`shopping_token`). Subsequent requests automatically authenticate locally.

### 2. Refresh Token Rotation (RTR)
To secure the central session against token theft, the IDP enforces Refresh Token Rotation:
- **One-Time Use**: Every verification of the `idp_session` token rotates it. The IDP marks the presented token `revoked = true` (reason: `rotated`) and generates a new token.
- **Session Family Tracking**: All rotated tokens in a lineage inherit the same `session_family_id`. The database records the `parent_id` and `rotated_at` timestamp.
- **Grace Period (15 Seconds)**: Concurrent requests (e.g., from multiple browser tabs) using the recently rotated token within 15 seconds are treated as valid. The IDP returns the already-generated child session instead of rotating again.
- **Replay & Theft Detection**: If a revoked token is presented *after* the 15-second grace period, the IDP assumes token theft, revokes the **entire session family** (`revoked_reason = 'replay_attack_detected'`), and forces re-authentication.

### 3. Distributed Authorization & RBAC
- **Token Format**: Access tokens are signed RS256 JWTs containing roles (`free`, `premium`) in the payload.
- **Key Verification**: Services dynamically retrieve and cache the IDP's public signing keys via the JWKS endpoint (`/.well-known/jwks.json`).
- **Independent Decisions**: Edge services perform JWT signature verification and role-based access control (RBAC) checks internally without querying the IDP on every request.

---

## Services & Ports

| Service | Public Port | Directory | Purpose |
|:---|:---|:---|:---|
| **Identity Provider (IdP)** | `3000` | `./idp` | Centralized authentication, session/RTR management, JWKS provider |
| **Shopping Service** | `3001` | `./shopping-service` | General customer profile and public catalog |
| **Prime Service** | `3002` | `./prime-service` | Restricted service requiring `premium` role access |
| **Music Service** | `3003` | `./music-service` | Dynamic track indexing with role-based track locks |
| **Shared Auth Library** | *N/A* | `./shared-auth` | Commmon express middleware for JWT validation & OAuth callbacks |

---

## Quick Start

### Prerequisites
- Docker and Docker Compose installed.
- Local Node.js (v22 recommended) if building locally.

### Start the System (Docker Compose)
To compile the React frontends and run all services in containers:
```bash
# 1. Install local dependencies and build React client bundles
./install-and-build.sh

# 2. Spin up containers (Postgres, IDP, and three services)
docker compose up --build
```
Once healthy, access the services at their respective local ports (e.g., `http://localhost:3001` for Shopping).

### Stop the System
```bash
docker compose down
```

---

## Test Accounts

### Premium User
- **Email**: `premium@email.com`
- **Password**: `password123`
- **Role**: `premium`
- **Access**: Full access to all services, Prime videos, and unlocked premium FLAC audio tracks.

### Free User
- **Email**: `free@email.com`
- **Password**: `password123`
- **Role**: `free`
- **Access**: Denied access to Prime service (403 Forbidden), premium audio tracks are locked.