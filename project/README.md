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

1. Start all services:
```bash
docker-compose up
```

2. Access the application:
   - Frontend: http://localhost:5173
   - Backend API: http://localhost:8000
   - API Health Check: http://localhost:8000/health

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
