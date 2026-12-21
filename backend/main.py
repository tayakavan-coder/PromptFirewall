
import json
import re
import secrets
import uuid
from pathlib import Path

from fastapi import (
    FastAPI,
    HTTPException,
    Depends,
    UploadFile,
    File,
)
from fastapi.security import OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, EmailStr

from backend.preprocessing import preprocess_text
from backend.rules import detect_rules
from backend.ml_model import predict_prompt
from backend.risk_score import calculate_risk

from backend.database import (
    initialize_database,
    save_scan,
    get_user_by_email,
    get_login_lock_seconds,
    record_failed_login,
    reset_login_attempts,
    create_user,
    get_scan_history,
    get_dashboard_stats,
    get_all_users,
    set_user_active,
    save_audit_log,
    get_audit_logs,
)

from backend.auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    require_admin,
)

from backend.file_scanner import (
    extract_file_text,
    FileScanError,
    MAX_FILE_SIZE,
)


app = FastAPI(
    title="PromptFirewall 3.0 API",
    description="Advanced AI Prompt Security Platform",
    version="3.2",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://prompt-firewall-ten.vercel.app"],
    allow_origin_regex=r"https://prompt-firewall-[a-z0-9-]+-tayakavan-coders-projects\.vercel\.app|https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------
# REQUEST MODELS
# ---------------------------------------------------------

class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class PromptRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=10000)


# ---------------------------------------------------------
# STARTUP
# ---------------------------------------------------------

@app.on_event("startup")
def startup_event():
    initialize_database()
    print("PromptFirewall 3.2 database initialized.")


# ---------------------------------------------------------
# GENERAL
# ---------------------------------------------------------

@app.get("/")
def home():
    return {
        "status": "online",
        "message": "PromptFirewall 3.0 API is running",
        "version": "3.2",
        "dashboard": "ready",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "backend": "connected",
        "version": "3.2",
        "features": [
            "prompt-scanning",
            "guest-session",
            "authentication",
            "pdf-scanning",
            "image-ocr",
            "scan-history",
            "dashboard-statistics",
            "admin-dashboard",
        ],
    }


# ---------------------------------------------------------
# GUEST SESSION
# ---------------------------------------------------------

@app.post("/guest-session")
def create_guest_session():
    """
    Creates a temporary-style guest account for the dashboard.
    The guest receives normal user permissions only.
    This endpoint is intended for local demonstration use.
    """

    guest_email = (
        f"guest-{uuid.uuid4().hex}@guest.promptfirewall.local"
    )

    try:
        guest_id = create_user(
            name="Guest Visitor",
            email=guest_email,
            password_hash=hash_password(
                secrets.token_urlsafe(32)
            ),
            role="user",
        )

        token = create_access_token(
            user_id=guest_id,
            role="user",
        )

        return {
            "status": "success",
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": guest_id,
                "name": "Guest Visitor",
                "email": guest_email,
                "role": "user",
            },
        }

    except Exception as error:
        print("GUEST SESSION ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not create guest session.",
        )


# ---------------------------------------------------------
# REGISTRATION
# Retained for existing account/admin workflows.
# No registration page is required in the frontend.
# ---------------------------------------------------------

@app.post("/register")
def register(request: RegisterRequest):

    if not re.search(r"[A-Z]", request.password):
        raise HTTPException(
            status_code=400,
            detail="Password must contain an uppercase letter",
        )

    if not re.search(r"[a-z]", request.password):
        raise HTTPException(
            status_code=400,
            detail="Password must contain a lowercase letter",
        )

    if not re.search(r"\d", request.password):
        raise HTTPException(
            status_code=400,
            detail="Password must contain a number",
        )

    if get_user_by_email(email=request.email):
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists",
        )

    try:
        user_id = create_user(
            request.name,
            request.email,
            hash_password(request.password),
            "user",
        )

    except Exception as error:
        print("REGISTER ERROR:", repr(error))
        raise HTTPException(
            status_code=400,
            detail="Could not create account",
        )

    return {
        "status": "success",
        "message": "Account created.",
        "user_id": user_id,
    }


# ---------------------------------------------------------
# LOGIN API
# Retained for existing admin accounts and Swagger testing.
# The frontend dashboard does not need to show a login page.
# ---------------------------------------------------------

def _authenticate_login(email, password, include_auth_header=False):
    normalized_email = str(email).strip().lower()

    lock_seconds = get_login_lock_seconds(normalized_email)

    if lock_seconds > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(lock_seconds)},
        )

    user = get_user_by_email(email=normalized_email)

    if not user or not verify_password(
        password,
        user["password_hash"],
    ):
        record_failed_login(normalized_email)

        headers = (
            {"WWW-Authenticate": "Bearer"}
            if include_auth_header
            else None
        )

        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password",
            headers=headers,
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="Account is disabled",
        )

    reset_login_attempts(normalized_email)
    return user


@app.post("/token", tags=["Authentication"])
def swagger_login(
    form_data: OAuth2PasswordRequestForm = Depends(),
):
    user = _authenticate_login(
        form_data.username,
        form_data.password,
        include_auth_header=True,
    )

    access_token = create_access_token(
        user["id"],
        user["role"],
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }


@app.post("/login")
def login(request: LoginRequest):
    user = _authenticate_login(
        request.email,
        request.password,
    )

    token = create_access_token(
        user["id"],
        user["role"],
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
            "role": user["role"],
        },
    }


# CURRENT USER
# ---------------------------------------------------------

@app.get("/me")
def me(current_user=Depends(get_current_user)):
    return {
        "id": current_user["id"],
        "name": current_user["name"],
        "email": current_user["email"],
        "role": current_user["role"],
    }


# ---------------------------------------------------------
# PROMPT ANALYSIS ENGINE
# ---------------------------------------------------------

def analyze_text(text: str):

    processed = preprocess_text(text)

    inspection_text = processed["normalized"]

    decoded_text = processed.get(
        "base64_decoded",
        [],
    )

    if decoded_text:
        inspection_text += " " + " ".join(
            decoded_text
        ).lower()

    rule_result = detect_rules(inspection_text)

    ml_result = predict_prompt(inspection_text)

    risk_result = calculate_risk(
        rule_result,
        ml_result,
    )

    return {
        "risk_score": risk_result["risk_score"],
        "decision": risk_result["decision"],
        "threat_count": rule_result.get("threat_count", 0),
        "threats": rule_result.get("threats", []),
        "ml_prediction": ml_result.get("prediction"),
        "ml_probability": ml_result.get("risk_probability"),
    }


# ---------------------------------------------------------
# PROMPT SCANNER
# ---------------------------------------------------------

@app.post("/scan")
def scan_prompt(
    request: PromptRequest,
    current_user=Depends(get_current_user),
):

    original_prompt = request.prompt.strip()

    if not original_prompt:
        raise HTTPException(
            status_code=400,
            detail="Prompt cannot be empty",
        )

    try:
        result = analyze_text(original_prompt)

        save_scan(
            original_prompt,
            result["risk_score"],
            result["decision"],
            json.dumps(result["threats"]),
            user_id=current_user["id"],
        )

        return {
            "status": "success",
            **result,
            "explanation": (
                f"Prompt analyzed. Decision: "
                f"{result['decision']}. "
                f"Risk score: {result['risk_score']}/100."
            ),
        }

    except Exception as error:
        print("SCAN ERROR:", repr(error))

        raise HTTPException(
            status_code=500,
            detail="Prompt scan failed. Check backend terminal.",
        )


# ---------------------------------------------------------
# FILE SCANNER: PDF / IMAGE
# ---------------------------------------------------------

@app.post("/scan-file")
async def scan_file(
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
):

    filename = Path(
        file.filename or "upload"
    ).name

    try:
        content = await file.read(MAX_FILE_SIZE + 1)

        if len(content) > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail="Maximum upload size is 10 MB.",
            )

        if not content:
            raise HTTPException(
                status_code=400,
                detail="Uploaded file is empty.",
            )

        extracted = extract_file_text(
            filename,
            content,
        )

        text_to_analyze = extracted["text"][:10000]

        if not text_to_analyze.strip():
            raise HTTPException(
                status_code=400,
                detail="No readable text found in this file.",
            )

        result = analyze_text(text_to_analyze)

        save_scan(
            f"FILE: {filename}\n{text_to_analyze}",
            result["risk_score"],
            result["decision"],
            json.dumps(result["threats"]),
            user_id=current_user["id"],
        )

        return {
            "status": "success",
            "filename": filename,
            "file_type": extracted["file_type"],
            "pages": extracted["pages"],
            "ocr_pages": extracted["ocr_pages"],
            "extracted_characters": len(extracted["text"]),
            **result,
            "explanation": (
                f"File analyzed. Decision: "
                f"{result['decision']}. "
                f"Risk score: {result['risk_score']}/100."
            ),
        }

    except FileScanError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except HTTPException:
        raise

    except Exception as error:
        print("FILE SCAN ERROR:", repr(error))

        raise HTTPException(
            status_code=500,
            detail="File scanning failed. Check backend terminal.",
        )

    finally:
        await file.close()


# ---------------------------------------------------------
# USER SCAN HISTORY
# ---------------------------------------------------------

@app.get("/history")
def history(current_user=Depends(get_current_user)):
    rows = get_scan_history(
        limit=100,
        user_id=current_user["id"],
    )

    items = []
    for row in rows:
        item = dict(row)
        try:
            threats = json.loads(item.get("threat_types") or "[]")
            item["threat_count"] = (
                len(threats) if isinstance(threats, list) else 0
            )
        except (TypeError, ValueError):
            item["threat_count"] = 0

        items.append(item)

    return {"items": items}


# USER DASHBOARD STATISTICS
# ---------------------------------------------------------

@app.get("/stats")
def stats(current_user=Depends(get_current_user)):

    return get_dashboard_stats(
        user_id=current_user["id"],
    )


# ---------------------------------------------------------
# ADMIN: USER MANAGEMENT
# ---------------------------------------------------------

@app.get("/admin/users")
def admin_users(admin=Depends(require_admin)):

    return {
        "users": get_all_users(),
    }


@app.patch("/admin/users/{user_id}/status")
def update_user_status(
    user_id: int,
    active: bool,
    admin=Depends(require_admin),
):

    if user_id == admin["id"] and not active:
        raise HTTPException(
            status_code=403,
            detail="Administrators cannot deactivate their own account.",
        )

    updated = set_user_active(
        user_id,
        active,
    )

    if not updated:
        raise HTTPException(
            status_code=404,
            detail="User not found or cannot modify admin",
        )

    save_audit_log(
        admin["id"],
        "USER_STATUS_CHANGED",
        f"User {user_id} active={active}",
    )

    return {
        "status": "success",
        "user_id": user_id,
        "active": active,
    }


# ---------------------------------------------------------
# ADMIN: GLOBAL STATISTICS
# ---------------------------------------------------------

@app.get("/admin/stats")
def admin_stats(admin=Depends(require_admin)):

    return get_dashboard_stats()


# ---------------------------------------------------------
# ADMIN: AUDIT LOGS
# ---------------------------------------------------------

@app.get("/admin/audit-logs")
def admin_audit_logs(admin=Depends(require_admin)):

    return {
        "items": get_audit_logs(),
    }


