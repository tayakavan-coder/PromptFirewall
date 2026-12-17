from pathlib import Path
import shutil

root = Path("backend")
auth_file = root / "auth.py"
main_file = root / "main.py"

if not auth_file.exists() or not main_file.exists():
    raise SystemExit("ERROR: backend/auth.py or backend/main.py not found.")

# Backup existing files
shutil.copy2(auth_file, root / "auth.py.backup")
shutil.copy2(main_file, root / "main.py.backup")

# Fix OAuth2 token URL
auth = auth_file.read_text(encoding="utf-8")
old = 'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")'
new = 'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")'

if old in auth:
    auth = auth.replace(old, new, 1)
elif new not in auth:
    raise SystemExit("ERROR: Could not find OAuth2PasswordBearer line in auth.py")

auth_file.write_text(auth, encoding="utf-8")

# Add Swagger OAuth2 form import
main = main_file.read_text(encoding="utf-8")

import_line = "from fastapi.security import OAuth2PasswordRequestForm"

if import_line not in main:
    lines = main.splitlines()
    fastapi_index = next(
        (i for i, line in enumerate(lines) if line.startswith("from fastapi import ")),
        None
    )
    if fastapi_index is None:
        raise SystemExit("ERROR: Could not find FastAPI import in main.py")
    lines.insert(fastapi_index + 1, import_line)
    main = "\n".join(lines) + "\n"

# Add separate Swagger login endpoint before existing JSON login
marker = '@app.post("/login")'

endpoint = '''

@app.post("/token", tags=["Authentication"])
def swagger_login(
    form_data: OAuth2PasswordRequestForm = Depends()
):
    user = get_user_by_email(email=form_data.username)

    if not user or not verify_password(
        form_data.password,
        user["password_hash"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"}
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="Account is disabled"
        )

    access_token = create_access_token(
        user["id"],
        user["role"]
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }

'''

if 'def swagger_login(' not in main:
    if marker not in main:
        raise SystemExit('ERROR: Existing @app.post("/login") not found. Backup files are available.')
    main = main.replace(marker, endpoint + marker, 1)

main_file.write_text(main, encoding="utf-8")

print("SUCCESS: Swagger OAuth2 login fix applied.")
print("SUCCESS: Existing JSON /login preserved.")
print("SUCCESS: Existing API endpoints preserved.")
print("BACKUPS: backend/auth.py.backup and backend/main.py.backup")
