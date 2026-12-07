"""
TernaryMessanger Database Layer (SQLite)
Zero-knowledge blind storage for PQC keys and ephemeral encrypted messages.
"""

import sqlite3
import hashlib
import secrets
from pathlib import Path
from typing import Optional, List, Dict, Any

DB_PATH = Path(__file__).parent / "tm_messenger.db"

def get_db():
    conn = sqlite3.connect(str(DB_PATH), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # Users Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        identity_key TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        registration_ip TEXT DEFAULT '127.0.0.1',
        is_suspended INTEGER DEFAULT 0,
        is_blocked INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # Safe migrations for existing users table
    cursor.execute("PRAGMA table_info(users)")
    cols = [r["name"] for r in cursor.fetchall()]
    if "registration_ip" not in cols:
        cursor.execute("ALTER TABLE users ADD COLUMN registration_ip TEXT DEFAULT '127.0.0.1'")
    if "is_suspended" not in cols:
        cursor.execute("ALTER TABLE users ADD COLUMN is_suspended INTEGER DEFAULT 0")
    if "is_blocked" not in cols:
        cursor.execute("ALTER TABLE users ADD COLUMN is_blocked INTEGER DEFAULT 0")
    if "country_code" not in cols:
        cursor.execute("ALTER TABLE users ADD COLUMN country_code TEXT DEFAULT 'IN'")
    if "country_name" not in cols:
        cursor.execute("ALTER TABLE users ADD COLUMN country_name TEXT DEFAULT 'India'")
    if "city" not in cols:
        cursor.execute("ALTER TABLE users ADD COLUMN city TEXT DEFAULT ''")

    # IP Geo Cache Table for fast zero-latency country lookups
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS ip_geo_cache (
        ip_address TEXT PRIMARY KEY,
        country_code TEXT NOT NULL,
        country_name TEXT NOT NULL,
        city TEXT DEFAULT '',
        cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # One-Time Pre-Keys Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS prekeys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        key_id INTEGER NOT NULL,
        public_key TEXT NOT NULL,
        is_used INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(username) REFERENCES users(username)
    )
    """)

    # Ephemeral Message Queue Table (Stored until delivery)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS messages (
        msg_id TEXT PRIMARY KEY,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        key_id INTEGER,
        ct_pqc TEXT NOT NULL,
        iv TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        status TEXT DEFAULT 'queued',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # Contacts & Mutual Invitations Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS contacts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL,
        contact_id TEXT NOT NULL,
        status TEXT DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id, contact_id)
    )
    """)

    # IP Registration Anti-Sybil Defense Table (1 User Per IP)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS ip_registrations (
        ip_address TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # Groups & Multi-Party Post-Quantum Chat Tables
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS groups (
        group_id TEXT PRIMARY KEY,
        group_name TEXT NOT NULL,
        creator TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS group_members (
        group_id TEXT NOT NULL,
        username TEXT NOT NULL,
        role TEXT DEFAULT 'member',
        joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (group_id, username),
        FOREIGN KEY(group_id) REFERENCES groups(group_id) ON DELETE CASCADE
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS group_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        msg_id TEXT NOT NULL,
        group_id TEXT NOT NULL,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        ct_pqc TEXT NOT NULL,
        iv TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        status TEXT DEFAULT 'queued',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # Admin Portal Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS admin_users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # Seed default Admin account if not present
    cursor.execute("SELECT username FROM admin_users WHERE username = 'admin'")
    if not cursor.fetchone():
        admin_pwd = hash_password("TernaryAdmin@2026!")
        cursor.execute("INSERT INTO admin_users (username, password_hash) VALUES ('admin', ?)", (admin_pwd,))

    # Auth Sessions (Single-Session Concurrency)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(username) REFERENCES users(username)
    )
    """)

    # Encrypted File Storage (100GB Global Quota, 7-Day Auto-Prune)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS encrypted_files (
        file_id TEXT PRIMARY KEY,
        uploader TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        file_hash TEXT DEFAULT '',
        status TEXT DEFAULT 'active',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(uploader) REFERENCES users(username)
    )
    """)

    conn.commit()
    conn.close()

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}:{h}"

def verify_password(password: str, hashed: str) -> bool:
    try:
        salt, h = hashed.split(":")
        check = hashlib.sha256((salt + password).encode()).hexdigest()
        return secrets.compare_digest(check, h)
    except Exception:
        return False
