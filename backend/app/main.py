from contextlib import asynccontextmanager
import logging
from typing import Optional

from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api import alerts, auth, dashboard, events, incidents, integrations, reports, rules, settings as settings_api, simulator
from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.security import decode_access_token, hash_password, rate_limiter
from app.models.models import SecurityEvent, User, UserRole
from app.services.detection_engine import ensure_default_rules
from app.services.simulator import SyntheticEventSimulator
from app.services.ws_manager import ws_manager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("sentinelx")


def bootstrap_application_data(db: Session) -> None:
    cfg = get_settings()
    ensure_default_rules(db)
    settings_api.ensure_default_settings(db)

    if cfg.ENABLE_DEMO_ACCOUNTS and db.query(User).count() == 0:
        demo_users = [
            User(
                email=cfg.DEMO_ADMIN_EMAIL.lower(),
                full_name="SentinelX SOC Admin",
                hashed_password=hash_password(cfg.DEMO_ADMIN_PASSWORD),
                role=UserRole.ADMINISTRATOR.value,
                is_active=True,
            ),
            User(
                email=cfg.DEMO_ANALYST_EMAIL.lower(),
                full_name="Lead Security Analyst",
                hashed_password=hash_password(cfg.DEMO_ANALYST_PASSWORD),
                role=UserRole.SECURITY_ANALYST.value,
                is_active=True,
            ),
            User(
                email=cfg.DEMO_VIEWER_EMAIL.lower(),
                full_name="Executive SOC Viewer",
                hashed_password=hash_password(cfg.DEMO_VIEWER_PASSWORD),
                role=UserRole.VIEWER.value,
                is_active=True,
            ),
        ]
        db.add_all(demo_users)
        db.commit()
        logger.info("Initialized demonstration RBAC accounts.")

    if cfg.ENABLE_DEMO_ACCOUNTS and cfg.APP_ENV != "test" and db.query(SecurityEvent).count() == 0:
        sim = SyntheticEventSimulator()
        sim.run_all(db)
        logger.info("Seeded initial labeled simulated telemetry for demonstration mode.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        bootstrap_application_data(db)
    finally:
        db.close()
    yield


cfg = get_settings()
app = FastAPI(
    title="SentinelX SIEM API",
    description="Real-Time Security Incident Detection & SIEM Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=cfg.cors_origin_list,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Wazuh-Signature", "X-Ingest-Source"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    if cfg.APP_ENV != "test":
        client_ip = request.client.host if request.client else "unknown"
        if not rate_limiter.check(client_ip):
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Please slow down requests."},
            )
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/health", tags=["Health"])
def health_check():
    db_ok = False
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    finally:
        db.close()

    return {
        "status": "healthy" if db_ok else "degraded",
        "service": "sentinelx-backend",
        "database": "connected" if db_ok else "disconnected",
        "websocket_clients": ws_manager.active_count,
    }


@app.websocket("/ws/alerts")
async def alerts_websocket(websocket: WebSocket, token: Optional[str] = Query(default=None)):
    if not token:
        await websocket.close(code=1008)
        return
    try:
        decode_access_token(token)
    except Exception:
        await websocket.close(code=1008)
        return

    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "message": "SentinelX real-time alert stream active."})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)


app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(rules.router)
app.include_router(reports.router)
app.include_router(integrations.router)
app.include_router(simulator.router)
app.include_router(settings_api.router)
