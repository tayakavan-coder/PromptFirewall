from unittest.mock import patch

import pytest
from fastapi import HTTPException

from backend.main import _authenticate_login


def make_user(active=True):
    return {
        "id": 1,
        "name": "Test User",
        "email": "test@example.com",
        "password_hash": "hashed-password",
        "role": "user",
        "is_active": active,
    }


@patch("backend.main.reset_login_attempts")
@patch("backend.main.verify_password", return_value=True)
@patch("backend.main.get_user_by_email")
@patch("backend.main.get_login_lock_seconds", return_value=0)
def test_successful_login_resets_failed_attempts(
    mock_lock, mock_user, mock_verify, mock_reset
):
    mock_user.return_value = make_user()

    user = _authenticate_login("TEST@example.com", "correct-password")

    assert user["id"] == 1
    mock_reset.assert_called_once_with("test@example.com")


@patch("backend.main.get_login_lock_seconds", return_value=420)
def test_locked_account_returns_429(mock_lock):
    with pytest.raises(HTTPException) as error:
        _authenticate_login("test@example.com", "password")

    assert error.value.status_code == 429
    assert error.value.headers["Retry-After"] == "420"


@patch("backend.main.record_failed_login")
@patch("backend.main.verify_password", return_value=False)
@patch("backend.main.get_user_by_email")
@patch("backend.main.get_login_lock_seconds", return_value=0)
def test_wrong_password_records_failed_attempt(
    mock_lock, mock_user, mock_verify, mock_record
):
    mock_user.return_value = make_user()

    with pytest.raises(HTTPException) as error:
        _authenticate_login("TEST@example.com", "wrong-password")

    assert error.value.status_code == 401
    mock_record.assert_called_once_with("test@example.com")


@patch("backend.main.record_failed_login")
@patch("backend.main.get_user_by_email", return_value=None)
@patch("backend.main.get_login_lock_seconds", return_value=0)
def test_unknown_email_records_failed_attempt(
    mock_lock, mock_user, mock_record
):
    with pytest.raises(HTTPException) as error:
        _authenticate_login("unknown@example.com", "password")

    assert error.value.status_code == 401
    mock_record.assert_called_once_with("unknown@example.com")


@patch("backend.main.verify_password", return_value=True)
@patch("backend.main.get_user_by_email")
@patch("backend.main.get_login_lock_seconds", return_value=0)
def test_disabled_account_is_rejected(
    mock_lock, mock_user, mock_verify
):
    mock_user.return_value = make_user(active=False)

    with pytest.raises(HTTPException) as error:
        _authenticate_login("test@example.com", "correct-password")

    assert error.value.status_code == 403
