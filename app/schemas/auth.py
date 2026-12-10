"""
Pydantic schemas for authentication.

A schema describes the exact shape of data the API accepts or returns.
FastAPI checks every incoming request against it automatically: a username with
spaces, or a 5-character password, is rejected with a 422 error before our code runs.
This is "input validation", one of the security topics in the Academy.
"""

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,20}$")
EMAIL_PATTERN = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[A-Za-z]{2,}$")

PASSWORD_MIN = 10
PASSWORD_MAX = 128


def check_password_strength(password: str) -> str:
    """Shared password rules for registration and password change."""
    if len(password) < PASSWORD_MIN:
        raise ValueError(f"Password must be at least {PASSWORD_MIN} characters.")
    if len(password) > PASSWORD_MAX:
        raise ValueError(f"Password must be at most {PASSWORD_MAX} characters.")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise ValueError("Password must contain at least one letter and one number.")
    return password


class RegisterRequest(BaseModel):
    username: str = Field(..., examples=["defender_07"])
    email: str = Field(..., examples=["student@example.com"])
    password: str = Field(..., examples=["correct-horse-42"])

    @field_validator("username")
    @classmethod
    def valid_username(cls, value: str) -> str:
        value = value.strip()
        if not USERNAME_PATTERN.fullmatch(value):
            raise ValueError("Username must be 3-20 characters: letters, numbers or underscore.")
        return value

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        value = value.strip().lower()
        if len(value) > 254 or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError("Enter a valid email address.")
        return value

    @field_validator("password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        return check_password_strength(value)

    @model_validator(mode="after")
    def password_not_username(self) -> "RegisterRequest":
        if self.username.lower() in self.password.lower():
            raise ValueError("Password must not contain your username.")
        return self


class LoginRequest(BaseModel):
    login: str = Field(..., min_length=1, max_length=254, description="Username or email")
    password: str = Field(..., min_length=1, max_length=PASSWORD_MAX)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=PASSWORD_MAX)
    new_password: str

    @field_validator("new_password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        return check_password_strength(value)

    @model_validator(mode="after")
    def must_differ(self) -> "ChangePasswordRequest":
        if self.current_password == self.new_password:
            raise ValueError("New password must be different from the current one.")
        return self


class ProfileOut(BaseModel):
    display_name: str
    avatar_key: str
    level: int
    rank_title: str
    total_xp: int
    xp_into_level: int
    xp_for_next: int
    level_percent: int
    coins: int
    current_streak: int
    onboarding_done: bool


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    role: str
    must_change_password: bool = False
    created_at: datetime
    profile: ProfileOut


class MessageOut(BaseModel):
    message: str
