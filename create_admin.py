
from getpass import getpass

from backend.database import (
    initialize_database,
    get_user_by_email,
    create_user
)
from backend.auth import hash_password


def main():
    initialize_database()

    print("\n=== PROMPTFIREWALL ADMIN SETUP ===")

    name = input("Admin name: ").strip()
    email = input("Admin email: ").strip().lower()
    password = getpass("Admin password: ")
    confirm = getpass("Confirm password: ")

    if len(name) < 2:
        print("Name must contain at least 2 characters.")
        return

    if len(password) < 10:
        print("Password must be at least 10 characters.")
        return

    if not any(c.isupper() for c in password):
        print("Password needs an uppercase letter.")
        return

    if not any(c.islower() for c in password):
        print("Password needs a lowercase letter.")
        return

    if not any(c.isdigit() for c in password):
        print("Password needs a number.")
        return

    if password != confirm:
        print("Passwords do not match.")
        return

    if get_user_by_email(email=email):
        print("An account with this email already exists.")
        return

    create_user(
        name,
        email,
        hash_password(password),
        role="admin"
    )

    print("\nAdmin account created successfully!")


if __name__ == "__main__":
    main()
