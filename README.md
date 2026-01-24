# LLM Secure Logging Framework

A beautiful, production-ready full-stack application for secure logging and monitoring of LLM systems. Built with modern technologies and featuring a stunning dark-mode interface with glassmorphism effects and neon accents.

## Tech Stack

**Backend:**
- Python FastAPI
- Uvicorn ASGI server

**Frontend:**
- React 18
- TypeScript
- Tailwind CSS
- Lucide React icons
- Vite

**Infrastructure:**
- Docker & Docker Compose
- Multi-service architecture

## Features

- Dark-mode dashboard with glassmorphism styling
- Neon cyan/blue accent colors
- Responsive sidebar navigation
- Real-time system monitoring
- Security analytics dashboard
- Log management interface
- Alert system
- Security auditor

## Getting Started

### Prerequisites

- Docker
- Docker Compose

### Running with Docker Compose

1. Configure secrets (recommended via a `.env` file based on `.env.example`):

```
cp .env.example .env
# Edit .env and set strong values for API_KEY and ENCRYPTION_KEY
```

2. Start all services:
```bash
docker-compose up --build
```

3. Access the application:
   - Frontend: http://localhost:5173
   - Backend API: http://localhost:8000
   - API Health Check (public): http://localhost:8000/health

Development note: the frontend dev server uses a Vite proxy so it can talk to the backend service inside Docker. The dev proxy configuration (in `vite.config.ts`) maps `/api`, `/events`, `/health`, and `/metrics` to `http://backend:8000` — in the frontend code use relative paths like `/api/logs` and `/events` so they work both in the browser and from within the container.

**Security notes**: Protected endpoints require a shared `X-API-Key` header with the value of `API_KEY` from your environment. These endpoints include `/ingest`, `/verify`, and `/snapshots` (and any `/admin/*` or `/export` endpoints). The `ENCRYPTION_KEY` must be set in the environment to use AES-GCM for encrypted backups; otherwise a warning is shown and a default insecure key is used (change this before production). Rate limiting (100 requests/min per IP) is enabled for protected endpoints.

---

## Local LLM Setup

You can run a local Ollama instance to host a small LLM for development and experimentation.

1. **Install Docker Desktop** (Windows/macOS) and ensure Docker is running.
2. **Pull a model** to your local Ollama instance (example):
```bash
# 3B model (recommended for balance of speed and capability)
ollama pull llama3.2:3b
# or use a faster smaller model if you prefer
ollama pull phi3
```
3. **Start the application and Ollama together**:
```bash
docker compose up --build
```

- Ollama will expose its API on http://localhost:11434 by default. Use `curl http://localhost:11434` (or `ollama list`) to confirm the service and available models.
- Note: This local LLM is for development and experimentation. Respect model licensing and data privacy when using real data.

---

### Development

To run in development mode with hot reload, use:
```bash
docker-compose up
```

Both frontend and backend will automatically reload when you make changes to the code.

### Stopping the Application

```bash
docker-compose down
```

## Project Structure

```
LLM-Secure-Logging/
├── backend/
│   ├── main.py              # FastAPI application
│   ├── requirements.txt     # Python dependencies
│   └── Dockerfile           # Backend container config
├── src/
│   ├── components/          # React components
│   │   ├── Sidebar.tsx
│   │   ├── Dashboard.tsx
│   │   ├── Logs.tsx
│   │   ├── Analysis.tsx
│   │   ├── Alerts.tsx
│   │   └── Auditor.tsx
│   ├── App.tsx              # Main application
│   └── main.tsx             # Entry point
├── docker-compose.yml       # Multi-service orchestration
├── Dockerfile               # Frontend container config
└── README.md
```

## API Endpoints

- `GET /health` - Health check endpoint

## Signed Forensic Export (Compliance)

You can export a signed forensic bundle containing logs, alerts, merkle proofs and a manifest. The endpoint requires the `X-API-Key` header.

- `GET /export/forensic?start_ts=&end_ts=` — Returns a ZIP containing:
  - `logs.json` — all logs in the given time range
  - `alerts.json` — subset of logs that have a verdict
  - `merkle_proofs.json` — merkle proofs and indices for logs
  - `manifest.json` — metadata and file SHA256s
  - `signature.hmac` — HMAC-SHA256 hex digest signing the ZIP bytes (see note)

Important: The server signs the ZIP bytes composed of `logs.json`, `alerts.json`, `merkle_proofs.json` and `manifest.json` (in that order) using the `EXPORT_SIGNING_KEY` environment variable. The resulting HMAC hex digest is written to `signature.hmac` and included in the delivered ZIP.

Verification (example - Python):

1. Extract `signature.hmac` from the ZIP to obtain the expected hex digest.
2. Recreate a ZIP (in the same order) with only `logs.json`, `alerts.json`, `merkle_proofs.json` and `manifest.json` (use ZIP_DEFLATED) and compute HMAC-SHA256 over the ZIP bytes using the same `EXPORT_SIGNING_KEY`.
3. Compare the computed digest to the value inside `signature.hmac`.

Example verification script (Python):

```py
import hmac, hashlib, zipfile

KEY = b"your-export-signing-key"

# paths
zip_path = "forensic-export.zip"

with zipfile.ZipFile(zip_path, "r") as z:
    signature = z.read("signature.hmac").decode().strip()
    files = ["logs.json", "alerts.json", "merkle_proofs.json", "manifest.json"]
    # create deterministic in-memory zip with same compression and order
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z2:
        for f in files:
            z2.writestr(f, z.read(f))
    zip_bytes = buf.getvalue()
    computed = hmac.new(KEY, zip_bytes, hashlib.sha256).hexdigest()
    assert computed == signature, "Signature mismatch!"
    print("Signature verified ✔")
```

Environment variables (add to your `.env`):

```
EXPORT_SIGNING_KEY=0123456789abcdef0123456789abcdef
# Optional: ntfy.sh push notifications
# Change NTFY_TOPIC to your personal topic (e.g., "llmsecure") and NTFY_SERVER to your server.
NTFY_TOPIC=llmsecure
NTFY_SERVER=https://ntfy.sh
```

### Push Notifications (ntfy.sh)

You can receive beautiful phone push notifications for critical threats and tamper events using `ntfy.sh` (or a self-hosted ntfy server). Configure `NTFY_TOPIC` and optionally `NTFY_SERVER` in your `.env` file as shown above.

- Triggers:
  - High-confidence suspicious or malicious detections (>= 85% confidence) will send a rich notification with Lucide-style emoji tags and an "Open Dashboard" action.
  - Tamper events (chain broken) will send an urgent tamper notification with lock and shield icons and an action to open the Auditor tab (and an optional HTTP "Lock System" action).

Test locally:

1. Start services (ensure `.env` contains `NTFY_TOPIC` and `NTFY_SERVER`).
2. Use the UI or send the test endpoints:
   - Trigger suspicious: `POST /api/test/suspicious` (requires `X-API-Key` header)
   - Trigger tamper: `POST /api/test/tamper` (requires `X-API-Key` header)

You should receive rich push notifications on your phone for these events (and the backend will log each notification send attempt).

---

## Design Philosophy

This application follows a modern 2025 AI security startup aesthetic with:
- Dark mode throughout
- Glassmorphism effects for depth
- Neon accents for visual interest
- Smooth animations and transitions
- Clean, minimal interface
- Production-ready quality

## License

MIT
