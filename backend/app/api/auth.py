from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
    verify_password,
)
from app.models.models import AuditLog, User, UserRole
from app.schemas.schemas import (
    LoginRequest,
    TokenResponse,
    UserCreateRequest,
    UserResponse,
    UserUpdateRequest,
)

router = APIRouter(tags=["Authentication & Users"])


def _record_audit(
    db: Session,
    actor_email: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    details: dict | None = None,
    ip_address: str | None = None,
) -> None:
    db.add(
        AuditLog(
            actor_email=actor_email,
            actor_role=actor_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
            ip_address=ip_address,
        )
    )
    db.commit()


@router.post("/api/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This user account has been deactivated.",
        )

    user.last_login = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    _record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="USER_LOGIN",
        resource_type="user",
        resource_id=str(user.id),
        ip_address=request.client.host if request.client else None,
    )

    settings = get_settings()
    token = create_access_token(subject=user.email, role=user.role, user_id=user.id)
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserResponse.model_validate(user),
    )


@router.get("/api/auth/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/api/auth/logout")
def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="USER_LOGOUT",
        resource_type="user",
        resource_id=str(current_user.id),
        ip_address=request.client.host if request.client else None,
    )
    return {"message": "Signed out successfully."}


@router.get("/api/auth/demo-mode")
def demo_mode_info():
    settings = get_settings()
    return {
        "demo_enabled": bool(settings.ENABLE_DEMO_ACCOUNTS and settings.APP_ENV != "production"),
        "roles": [
            {"role": "ADMINISTRATOR", "email": settings.DEMO_ADMIN_EMAIL},
            {"role": "SECURITY_ANALYST", "email": settings.DEMO_ANALYST_EMAIL},
            {"role": "VIEWER", "email": settings.DEMO_VIEWER_EMAIL},
        ]
        if settings.ENABLE_DEMO_ACCOUNTS and settings.APP_ENV != "production"
        else [],
    }


@router.get("/api/users", response_model=List[UserResponse])
def list_users(
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    return db.query(User).order_by(User.created_at.asc()).all()


@router.post("/api/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    email = payload.email.lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User with this email already exists.")
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role=payload.role.value,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    _record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="USER_CREATED",
        resource_type="user",
        resource_id=str(user.id),
        details={"created_email": user.email, "role": user.role},
        ip_address=request.client.host if request.client else None,
    )
    return user


@router.patch("/api/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.role is not None:
        user.role = payload.role.value
    if payload.is_active is not None:
        if user.id == current_user.id and not payload.is_active:
            raise HTTPException(status_code=400, detail="Administrators cannot deactivate their own account.")
        user.is_active = payload.is_active
    if payload.password:
        user.hashed_password = hash_password(payload.password)

    db.commit()
    db.refresh(user)
    _record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="USER_UPDATED",
        resource_type="user",
        resource_id=str(user.id),
        details={"role": user.role, "is_active": user.is_active},
        ip_address=request.client.host if request.client else None,
    )
    return user
