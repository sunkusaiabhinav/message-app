"""Same-origin cookie authentication for the messaging app tutorial."""

import hashlib
import os
import re
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, SecretStr, field_validator
from pymongo import MongoClient
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError, PyMongoError

# --------------------------------------------------
# 1. MongoDB Configuration
# --------------------------------------------------

# MongoDB Configuration

client: MongoClient = MongoClient(
    os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017"),
    serverSelectionTimeoutMS=4000,
    connect=False,
)

db: Database = client[os.getenv("MONGO_DB", "message_app")]

hasher = PasswordHasher()
dummy_hash = hasher.hash(secrets.token_urlsafe(32))

secure = os.getenv("COOKIE_SECURE", "false").lower() == "true"

lifetime = 8 * 3600
cookie = "chat_session"


def now() -> datetime:
    return datetime.now(UTC)


# --------------------------------------------------
# 2. Application Lifespan
# --------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    db.users.create_index("username", unique=True)
    db.sessions.create_index("expires_at", expireAfterSeconds=0)
    db.attempts.create_index("expires_at", expireAfterSeconds=0)

    yield

    client.close()


app = FastAPI(title="Message app", lifespan=lifespan)


# --------------------------------------------------
# 3. Security Middleware
# --------------------------------------------------


@app.middleware("http")
async def protect(request: Request, call_next: Any) -> Response:

    if request.method == "POST" and request.headers.get("X-App") != "chat":
        return JSONResponse(
            {"detail": "Missing X-App header."},
            status_code=403,
        )

    response = await call_next(request)

    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"

    return response


# --------------------------------------------------
# 4. Exception Handlers
# --------------------------------------------------


@app.exception_handler(RequestValidationError)
async def invalid(
    request: Request,
    error: RequestValidationError,
) -> JSONResponse:

    return JSONResponse(
        {"detail": "Check the required fields and their lengths."},
        status_code=422,
    )


@app.exception_handler(PyMongoError)
async def unavailable(
    request: Request,
    error: PyMongoError,
) -> JSONResponse:

    return JSONResponse(
        {"detail": "Database unavailable. Please retry."},
        status_code=503,
    )


# --------------------------------------------------
# 5. Pydantic Schemas
# --------------------------------------------------


class Username(BaseModel):

    username: str = Field(pattern=r"^[a-z0-9_]{3,30}$")

    @field_validator("username", mode="before")
    @classmethod
    def normalize(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value


class Credentials(Username):

    password: SecretStr = Field(min_length=1, max_length=128)


class Signup(Credentials):

    password: SecretStr = Field(min_length=15, max_length=128)

    name: str = Field(min_length=1, max_length=80)
    city: str = Field(min_length=1, max_length=80)
    country: str = Field(min_length=1, max_length=80)

    @field_validator("name", "city", "country", mode="before")
    @classmethod
    def clean(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value


# --------------------------------------------------
# 6. Rate Limiting
# --------------------------------------------------


def limit(
    request: Request,
    action: str,
    maximum: int,
) -> None:

    stamp = now()

    key = (
        f"{action}:{request.client.host if request.client else 'unknown'}:"
        f"{int(stamp.timestamp()) // 60}"
    )

    row = db.attempts.find_one_and_update(
        {"_id": key},
        {
            "$inc": {"count": 1},
            "$setOnInsert": {"expires_at": stamp + timedelta(minutes=2)},
        },
        upsert=True,
        return_document=True,
    )

    if row and row["count"] > maximum:
        raise HTTPException(
            429,
            "Too many requests. Try again in a minute.",
        )


# --------------------------------------------------
# 7. Username Availability API
# --------------------------------------------------


@app.get("/api/available")
def available(request: Request, username: str) -> dict[str, bool]:

    limit(request, "check", 90)

    if not re.fullmatch(r"[a-z0-9_]{3,30}", username.strip().lower()):
        raise HTTPException(422, "Invalid username.")

    return {
        "available": db.users.find_one(
            {"username": username.strip().lower()},
            {"_id": 1},
        )
        is None
    }


# --------------------------------------------------
# 8. Signup API
# --------------------------------------------------


@app.post("/api/signup", status_code=201)
def signup(
    data: Signup,
    request: Request,
    x_app: str = Header(..., alias="X-App"),
) -> dict[str, str]:

    limit(request, "signup", 8)

    user: dict[str, Any] = data.model_dump(exclude={"password"})

    user["password_hash"] = hasher.hash(data.password.get_secret_value())

    user["created_at"] = now()

    try:
        db.users.insert_one(user)

    except DuplicateKeyError:
        raise HTTPException(
            409,
            "Username taken. Choose another one.",
        ) from None

    return {"username": data.username}


# --------------------------------------------------
# 9. Session Management
# --------------------------------------------------


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def revoke(request: Request) -> None:

    token = request.cookies.get(cookie)

    if token:
        db.sessions.delete_one({"_id": digest(token)})


# --------------------------------------------------
# 10. Signin API
# --------------------------------------------------


@app.post("/api/signin")
def signin(
    data: Credentials,
    request: Request,
    response: Response,
    x_app: str = Header(..., alias="X-App"),
) -> dict[str, str]:

    limit(request, "signin", 12)

    user = db.users.find_one({"username": data.username})

    try:
        hasher.verify(
            user["password_hash"] if user else dummy_hash,
            data.password.get_secret_value(),
        )

    except VerifyMismatchError:
        user = None

    if not user:
        raise HTTPException(
            401,
            "Invalid username or password.",
        )

    revoke(request)

    token = secrets.token_urlsafe(32)

    db.sessions.insert_one(
        {
            "_id": digest(token),
            "user_id": user["_id"],
            "expires_at": now() + timedelta(seconds=lifetime),
        }
    )

    response.set_cookie(
        cookie,
        token,
        max_age=lifetime,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )

    return {
        "name": user["name"],
        "username": user["username"],
    }


# --------------------------------------------------
# 11. Current User API
# --------------------------------------------------


@app.get("/api/me")
def me(request: Request) -> dict[str, Any]:

    token = request.cookies.get(cookie, "")

    session = db.sessions.find_one(
        {
            "_id": digest(token),
            "expires_at": {"$gt": now()},
        }
    )

    if session:

        user = db.users.find_one(
            {"_id": session["user_id"]},
            {"_id": 0, "username": 1, "name": 1},
        )

        if user:
            return user

    raise HTTPException(
        401,
        "Please sign in again.",
    )


# --------------------------------------------------
# 12. Logout API
# --------------------------------------------------


@app.post("/api/logout")
def logout(
    request: Request,
    response: Response,
    x_app: str = Header(..., alias="X-App"),
) -> dict[str, bool]:

    revoke(request)

    response.delete_cookie(
        cookie,
        path="/",
        secure=secure,
        httponly=True,
        samesite="lax",
    )

    return {"signed_out": True}


# --------------------------------------------------
# 13. React Static Files
# --------------------------------------------------

dist = Path(__file__).resolve().parents[1] / "frontend" / "dist"

if dist.is_dir():
    app.mount(
        "/",
        StaticFiles(directory=dist, html=True),
        name="react",
    )
