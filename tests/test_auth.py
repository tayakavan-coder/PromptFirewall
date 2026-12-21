import pytest
from fastapi import HTTPException

from backend import auth


def test_active_user_can_authenticate(monkeypatch):
    user = {
        "id": 1,
        "email": "user@example.com",
        "role": "user",
        "is_active": True,
    }

    monkeypatch.setattr(
        auth,
        "get_user_by_email",
        lambda user_id: user,
    )

    token = auth.create_access_token(1, "user")
    result = auth.get_current_user(token=token)

    assert result["id"] == 1
    assert result["is_active"] is True


def test_inactive_user_cannot_authenticate(monkeypatch):
    user = {
        "id": 2,
        "email": "inactive@example.com",
        "role": "user",
        "is_active": False,
    }

    monkeypatch.setattr(
        auth,
        "get_user_by_email",
        lambda user_id: user,
    )

    token = auth.create_access_token(2, "user")

    with pytest.raises(HTTPException) as error:
        auth.get_current_user(token=token)

    assert error.value.status_code == 401


def test_invalid_token_is_rejected():
    with pytest.raises(HTTPException) as error:
        auth.get_current_user(token="invalid.token.value")

    assert error.value.status_code == 401


def test_admin_role_is_allowed():
    admin = {
        "id": 1,
        "role": "admin",
        "is_active": True,
    }

    result = auth.require_admin(current_user=admin)

    assert result["role"] == "admin"


def test_regular_user_cannot_access_admin():
    user = {
        "id": 2,
        "role": "user",
        "is_active": True,
    }

    with pytest.raises(HTTPException) as error:
        auth.require_admin(current_user=user)

    assert error.value.status_code == 403
