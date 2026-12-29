# Experimind Labs Platform

Clean, local-first 3-module platform for **Experimind Labs** (`v3.0.0` codebase — **Platform v4** cutover from the archived legacy branch `archive/legacy-pre-v4` / tag `v1-legacy-archive`):

1. **Inventory Management** — 322 real catalog items from `data/Assets.csv` (all starting as *Pending Stocktake*), Grid/Table views with photos, local `/uploads` image storage (inline DB data URLs on Vercel), ISO Code128-B + QR Model 2 printable labels, USB & Camera Barcode/QR scanner, Serial Numbers, Purchase Requests, In-House Prep Orders, Bulk CSV Import/Export, and immutable row-locked PostgreSQL `stock_ledger`.
2. **Project Management** — Dynamic Kit / Prastuti Builder (Science vs. Math & Universal Crate rules), Multi-School Quantity & Crate Engine, Cross-Project Stock Conflict Detector, Sourcing Matrix, 3-Tier Sticker Print Hub, Versioned Site Surveys, Tasks, 6-Check Packing QC, Delivery/Setup, Workshop Loans, and Budget/Revenue/Expense Tracker.
3. **Customer Storefront & Admin Queue** — Public storefront reading from the exact same Inventory stock truth, UPI QR (`experimindlabs@upi`) + UTR checkout, Order Tracking, DB-backed Institutional Bulk Quote requests (convertible to Projects), and atomic stock deduction on Admin dispatch.

## Repository Layout

```text
data/Assets.csv                 # 322 real Experimind Labs catalog items
docs/reference/                 # Archived business/domain specs (Prastuti, Dynamic Builder)
public/index.html               # Single-file SPA (Inventory, Projects, Customer Storefront)
server/index.ts                 # Express REST API & static SPA server
server/auth.ts                  # scrypt password hashing & HttpOnly cookie sessions
server/domain/prastuti.ts       # Prastuti demand & crate rule engine
server/schema.sql               # PostgreSQL 17 schema (idempotent)
server/init_db.ts               # Cross-platform schema initializer (npm run db:init)
server/seed_real_inventory.ts   # Idempotent admin + 323-item CSV seeder
tests/domain.test.mjs           # Domain invariants, Code128-B, QR Model 2, scrypt tests
docker-compose.yml              # Local PostgreSQL 17 service
.github/workflows/ci.yml        # GitHub Actions CI (script parse, typecheck, build, test)
```

## Quick Start

### 1. Configure Environment & Start PostgreSQL 17

- **macOS / Linux:**
  ```bash
  cp .env.example .env
  docker compose up -d
  ```
- **Windows PowerShell:**
  ```powershell
  Copy-Item .env.example .env
  docker compose up -d
  ```

*(If using an existing local PostgreSQL 17 instance instead of Docker, set `DATABASE_URL` in `.env` accordingly.)*

> **Security:** Change `ADMIN_PASSWORD` and `SESSION_SECRET` in `.env` before exposing or deploying. Never commit `.env` (it is ignored by `.gitignore`).

### 2. Install, Initialize Schema & Seed Data

```bash
npm install
npm run db:init
npm run db:seed
```

`npm run db:init` executes `server/schema.sql` cross-platform using Node/`pg` (no local `psql` binary required). `npm run db:seed` creates the default Admin (`ADMIN_EMAIL` / `ADMIN_PASSWORD`) and seeds all **322** items from `data/Assets.csv` as *Pending Stocktake*.

### 3. Run & Verify

```bash
npm run typecheck
npm run build
npm test
npm run dev
```

Open **http://127.0.0.1:3100**:
- Every visitor sees the **Sign-In page** (no guest mode in production).
- Sign in with `ADMIN_EMAIL` / `ADMIN_PASSWORD` from `.env`, then add teammates under **Profile & Account → Team & Access Roles** (`ADMIN`, `STAFF`, or `VIEWER`) with auto-generated one-time temporary passwords.
- For production-style execution after `npm run build`, run `npm run start:prod`.

## Key API Endpoints

| Area | Endpoints |
| --- | --- |
| Health & Auth | `GET /api/health`, `GET /api/auth/me`, `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/change-password` |
| Team & Roles (`ADMIN` only) | `GET/POST /api/users`, `PATCH/DELETE /api/users/:id`, `POST /api/users/:id/reset-password` (`ADMIN`, `STAFF`, `VIEWER` roles) |
| Bootstrap (Auth required) | `GET /api/bootstrap` (returns full ops data for `ADMIN`/`STAFF`/`VIEWER`; `teamMembers` included for `ADMIN`) |
| Inventory & Ledger | `GET/POST /api/inventory`, `PUT/DELETE /api/inventory/:sku`, `POST /api/inventory/import`, `POST /api/inventory/movements` |
| Procurement & Prep | `POST /api/purchase-requests`, `POST /api/purchase-requests/:id/approve`, `POST /api/purchase-requests/:id/receive`, `POST /api/prep-orders`, `POST /api/prep-orders/:id/complete` |
| Serials, Kits & Projects | `GET/POST /api/serials`, `PATCH /api/serials/:id`, `GET /api/kits`, `PUT /api/kits/:id`, `GET /api/projects`, `PUT /api/projects/:id` |
| Storefront & Orders | `GET /api/store/catalog`, `GET/POST /api/store/orders`, `GET /api/store/orders/track`, `POST /api/store/orders/:id/utr`, `POST /api/store/orders/:id/status` |
| Uploads | `POST /api/uploads/image` |

## Deploy to Vercel

This repo is configured for Vercel (`api/index.ts` wraps the Express app from `server/index.ts`, and `vercel.json` serves `public/` statically while routing `/api/*` to the serverless function).

1. **Create a hosted PostgreSQL 17 database** (e.g., Neon, Supabase, or a Vercel Marketplace Postgres integration). Local `127.0.0.1:5432` cannot be reached from Vercel.
2. **Initialize & seed the hosted database once** from your machine:
   ```powershell
   $env:DATABASE_URL="<your-hosted-postgres-url>"
   npm run db:init
   npm run db:seed
   ```
3. **Import `experimind-labs-inventory/experimind-labs-inventory` in Vercel** and set these Environment Variables before deploying:
   - `DATABASE_URL` — your hosted PostgreSQL connection string (`sslmode=require` recommended)
   - `ADMIN_EMAIL` — admin login email (e.g., `admin@experimindlabs.com`)
   - `ADMIN_PASSWORD` — strong admin password
   - `SESSION_SECRET` — random 32+ byte secret

> **Serverless uploads note:** Because Vercel's filesystem is read-only/ephemeral, `POST /api/uploads/image` returns validated image data URLs on Vercel so photos persist in PostgreSQL (within Vercel's ~4.5 MB serverless request payload limit). For large media libraries, attach object storage such as Vercel Blob or S3.

## Documentation & Legacy History

- Archived business/domain specifications (Prastuti rules, Quantity Engine, Dynamic Builder specs) are kept in [docs/reference/](docs/reference/) — see [docs/README.md](docs/README.md).
- The previous pre-v4 codebase is safely preserved on branch `archive/legacy-pre-v4` and tag `v1-legacy-archive`.
