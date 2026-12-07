from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user, require_roles
from app.models.models import User, UserRole
from app.services.alert_manager import serialize_alert_ws_payload
from app.services.simulator import SCENARIO_DEFINITIONS, SyntheticEventSimulator
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/simulator", tags=["Synthetic Telemetry Simulator"])
simulator = SyntheticEventSimulator()


@router.get("/scenarios")
def list_scenarios(current_user: User = Depends(get_current_user)):
    return [
        {"id": key, "name": val["name"], "description": val["description"]}
        for key, val in SCENARIO_DEFINITIONS.items()
    ]


@router.post("/sample")
async def generate_sample(
    count: int = Query(default=12, ge=1, le=50),
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    res = simulator.generate_sample_events(db, count=count)
    for alert in res["alerts"]:
        await ws_manager.broadcast(serialize_alert_ws_payload(alert))
    return {
        "simulated": True,
        "events_processed": res["events_processed"],
        "alerts_generated": res["alerts_generated"],
        "incidents_created": res["incidents_created"],
    }


@router.post("/scenario/{scenario_name}")
async def run_scenario(
    scenario_name: str,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    try:
        res = simulator.run_scenario(db, scenario_name)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    for alert in res["alerts"]:
        await ws_manager.broadcast(serialize_alert_ws_payload(alert))
    return {
        "simulated": True,
        "scenario": scenario_name,
        "events_processed": res["events_processed"],
        "alerts_generated": res["alerts_generated"],
        "incidents_created": res["incidents_created"],
    }


@router.post("/run-all")
async def run_all_scenarios(
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    res = simulator.run_all(db)
    for alert in res["alerts"]:
        await ws_manager.broadcast(serialize_alert_ws_payload(alert))
    return {
        "simulated": True,
        "events_processed": res["events_processed"],
        "alerts_generated": res["alerts_generated"],
        "incidents_created": res["incidents_created"],
    }


@router.post("/reset")
def reset_simulated_data(
    include_all: bool = Query(default=False),
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
):
    if include_all and current_user.role != UserRole.ADMINISTRATOR.value:
        raise HTTPException(status_code=403, detail="Only administrators can clear non-simulated telemetry.")
    stats = simulator.reset_demo_data(db, include_all_telemetry=include_all)
    return {"status": "reset_complete", **stats}
