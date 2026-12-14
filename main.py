
import os
import re
import sqlite3
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from starlette.middleware.sessions import SessionMiddleware


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "soeunz_members.db"

SESSION_SECRET = os.environ.get("SESSION_SECRET")

if not SESSION_SECRET:
    raise RuntimeError(
        "SESSION_SECRET is missing. Set it before starting the server."
    )

app = FastAPI(title="SOEUNZ TOP-UP API")

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    session_cookie="soeunz_session",
    max_age=60 * 60 * 24 * 7,
    same_site="lax",
    https_only=False,  # Local development only
)

password_hash = PasswordHash.recommended()


# DATABASE

def get_db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


@app.on_event("startup")
def startup():
    initialize_database()


# REQUEST MODELS

class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=24)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=10, max_length=128)
    confirm_password: str = Field(min_length=10, max_length=128)


class LoginRequest(BaseModel):
    identifier: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


# HELPERS

def get_member(user_id):
    with get_db() as db:
        return db.execute(
            """
            SELECT id, username, email, created_at
            FROM members
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()


def member_response(member):
    return {
        "id": member["id"],
        "username": member["username"],
        "email": member["email"],
        "created_at": member["created_at"],
    }


def error(message, status=400):
    return JSONResponse(
        status_code=status,
        content={"success": False, "message": message}
    )


# HOMEPAGE

@app.get("/")
def homepage():
    return FileResponse(BASE_DIR / "index.html")


@app.get("/auth")
def authentication_page():
    return FileResponse(BASE_DIR / "auth.html")


# REGISTER

@app.post("/api/register")
def register(data: RegisterRequest, request: Request):

    username = data.username.strip()
    email = data.email.strip().lower()

    if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
        return error(
            "Username must contain 3-24 letters, numbers or underscores."
        )

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return error("Please enter a valid email address.")

    if data.password != data.confirm_password:
        return error("Passwords do not match.")

    hashed_password = password_hash.hash(data.password)

    try:
        with get_db() as db:
            cursor = db.execute(
                """
                INSERT INTO members
                (username, email, password_hash)
                VALUES (?, ?, ?)
                """,
                (username, email, hashed_password)
            )
            user_id = cursor.lastrowid

    except sqlite3.IntegrityError:
        return error("Username or email is already registered.")

    request.session.clear()
    request.session["user_id"] = user_id

    member = get_member(user_id)

    return {
        "success": True,
        "message": "Account created successfully.",
        "member": member_response(member)
    }


# LOGIN

@app.post("/api/login")
def login(data: LoginRequest, request: Request):

    identifier = data.identifier.strip()

    with get_db() as db:
        member = db.execute(
            """
            SELECT *
            FROM members
            WHERE username = ? COLLATE NOCASE
               OR email = ? COLLATE NOCASE
            """,
            (identifier, identifier)
        ).fetchone()

    if not member:
        return error("Invalid username/email or password.", 401)

    if not password_hash.verify(
        data.password,
        member["password_hash"]
    ):
        return error("Invalid username/email or password.", 401)

    request.session.clear()
    request.session["user_id"] = member["id"]

    return {
        "success": True,
        "message": "Login successful.",
        "member": member_response(member)
    }


# CURRENT MEMBER

@app.get("/api/me")
def current_member(request: Request):

    user_id = request.session.get("user_id")

    if not user_id:
        return {
            "authenticated": False,
            "member": None
        }

    member = get_member(user_id)

    if not member:
        request.session.clear()
        return {
            "authenticated": False,
            "member": None
        }

    return {
        "authenticated": True,
        "member": member_response(member)
    }


# LOGOUT

@app.post("/api/logout")
def logout(request: Request):

    request.session.clear()

    return {
        "success": True,
        "message": "Logged out successfully."
    }
