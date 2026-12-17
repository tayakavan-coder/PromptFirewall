from pathlib import Path
import re
import shutil

root = Path("backend")
main_file = root / "main.py"
auth_file = root / "auth.py"
backup = root / "main.py.backup"

if not backup.exists():
    raise SystemExit("ERROR: main.py.backup not found. No changes made.")

# Restore original main.py before applying a clean patch
shutil.copy2(backup, main_file)
main = main_file.read_text(encoding="utf-8")

# Insert OAuth2 import AFTER the complete FastAPI import block
import_line = "from fastapi.security import OAuth2PasswordRequestForm\n"

if import_line.strip() not in main:
    pattern = r"(?m)^from fastapi import \(\n(?:.*\n)*?^\)\s*$"
    match = re.search(pattern, main)

    if not match:
        raise SystemExit("ERROR: Could not locate FastAPI import block.")

    position = match.end()
    main = main[:position] + "\n" + import_line + main[position:]

# Add Swagger token endpoint without changing existing JSON login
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
        raise SystemExit('ERROR: Existing @app.post("/login") not found.')
    main = main.replace(marker, endpoint + marker, 1)

main_file.write_text(main, encoding="utf-8")

# Verify OAuth2 token URL
auth = auth_file.read_text(encoding="utf-8")
auth = auth.replace(
    'OAuth2PasswordBearer(tokenUrl="/login")',
    'OAuth2PasswordBearer(tokenUrl="/token")'
)
auth_file.write_text(auth, encoding="utf-8")

print("SUCCESS: main.py import fixed.")
print("SUCCESS: Swagger /token endpoint added.")
print("SUCCESS: Existing /login endpoint preserved.")
