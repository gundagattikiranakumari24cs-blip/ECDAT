"""SQLite user authentication and session helpers for ECDAT."""

from __future__ import annotations

import os
import sqlite3
from functools import wraps
from typing import Any, Callable, Dict, Optional

from flask import flash, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "ecdat.db")


def get_db_connection(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory enabled."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = DB_PATH) -> None:
    """Initialize the SQLite database and create the users table if missing."""
    with get_db_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()


def create_user(name: str, email: str, password: str, db_path: str = DB_PATH) -> int:
    """Create a new user with a securely hashed password and return the user ID."""
    normalized_email = email.strip().lower()
    password_hash = generate_password_hash(password)
    with get_db_connection(db_path) as conn:
        cursor = conn.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
            (name.strip(), normalized_email, password_hash),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_user_by_email(email: str, db_path: str = DB_PATH) -> Optional[Dict[str, Any]]:
    """Fetch a user record by normalized email."""
    normalized_email = email.strip().lower()
    with get_db_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, name, email, password_hash, created_at FROM users WHERE email = ?",
            (normalized_email,),
        ).fetchone()
    return dict(row) if row else None


def get_user_by_id(user_id: int, db_path: str = DB_PATH) -> Optional[Dict[str, Any]]:
    """Fetch public user profile fields by ID."""
    with get_db_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, name, email, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return dict(row) if row else None


def verify_user_credentials(email: str, password: str, db_path: str = DB_PATH) -> Optional[Dict[str, Any]]:
    """Verify email and password; return public user dict if valid, else None."""
    user = get_user_by_email(email, db_path=db_path)
    if not user:
        return None
    if not check_password_hash(user["password_hash"], password):
        return None
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "created_at": user["created_at"],
    }


def login_required(view_func: Callable) -> Callable:
    """Protect HTML page routes so only logged-in users can access them."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to access the ECDAT security dashboards.", "warning")
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def api_login_required(view_func: Callable) -> Callable:
    """Protect JSON/PDF API routes with HTTP 401 when unauthenticated."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required. Please log in."}), 401
        return view_func(*args, **kwargs)

    return wrapped
