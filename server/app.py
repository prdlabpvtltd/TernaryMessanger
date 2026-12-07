"""
TernaryMessanger (TM) Main API & Blind Relay Gateway
Polygonal Research & Development Lab Pvt Ltd
"""

import os
import json
import uuid
import secrets
import asyncio
import hashlib
from pathlib import Path
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException, Query, Request, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from .database import init_db, get_db, hash_password, verify_password
from .connection_manager import manager

app = FastAPI(
    title="TernaryMessanger Core",
    description="Post-Quantum Cryptographic E2EE Messaging Platform powered by TernaryShield-V2",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Encrypted file storage configuration (10MB file limit, 100GB total quota, 7-day TTL)
UPLOADS_DIR = Path(__file__).parent / "uploads"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB per file
MAX_TOTAL_STORAGE = 100 * 1024 * 1024 * 1024  # 100 GB total quota

async def prune_expired_files():
    """Removes encrypted files older than 7 days to maintain 7-day TTL and 100GB cap."""
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT file_id FROM encrypted_files 
            WHERE status = 'active' 
            AND created_at <= datetime('now', '-7 days')
        """)
        rows = cursor.fetchall()
        for r in rows:
            fid = r["file_id"]
            p = UPLOADS_DIR / f"{fid}.enc"
            if p.exists():
                try:
                    os.remove(p)
                except Exception:
                    pass
            cursor.execute("UPDATE encrypted_files SET status = 'expired' WHERE file_id = ?", (fid,))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[PruneWorker] Exception: {e}")

async def auto_prune_loop():
    while True:
        await prune_expired_files()
        await asyncio.sleep(3600)  # Check every 1 hour

# Initialize database schema and auto-pruning worker on startup
@app.on_event("startup")
async def on_startup():
    init_db()
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    asyncio.create_task(auto_prune_loop())

# =========================================================================
# SCHEMAS
# =========================================================================
class PreKeyItem(BaseModel):
    key_id: int
    public_key: str

class RegisterRequest(BaseModel):
    username: str
    display_name: str
    password: str
    identity_key: str
    fingerprint: str
    one_time_prekeys: List[PreKeyItem] = []

class LoginRequest(BaseModel):
    username: str
    password: str

class ContactActionRequest(BaseModel):
    target_username: str
    action: Optional[str] = "accept"

class CreateGroupRequest(BaseModel):
    group_name: str
    members: List[str]

class AdminLoginRequest(BaseModel):
    username: str
    password: str

class AdminActionRequest(BaseModel):
    action: str  # 'suspend', 'reactivate', 'block', 'delete', 'reset_ip'

# =========================================================================
# HELPERS
# =========================================================================
def get_client_ip(request: Request) -> str:
    """Extracts client IP, respecting trusted proxy headers."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    return request.client.host if request.client else "127.0.0.1"

def get_flag_emoji(country_code: str) -> str:
    """Converts 2-letter ISO country code into regional indicator flag emoji."""
    if not country_code or len(country_code) != 2 or country_code.upper() in ("UN", "LO"):
        return "🌐"
    try:
        return "".join(chr(127397 + ord(c.upper())) for c in country_code)
    except Exception:
        return "🌐"

def resolve_ip_geo(ip: str) -> dict:
    """Resolves IP address to country and city with persistent SQLite caching."""
    ip = ip.strip() if ip else "127.0.0.1"
    if ip in ("127.0.0.1", "::1", "localhost", "0.0.0.0"):
        return {"country_code": "IN", "country_name": "India (Local Node)", "city": "Kochi"}

    if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3")):
        return {"country_code": "IN", "country_name": "India (Intranet)", "city": "Private"}

    # Check cache
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT country_code, country_name, city FROM ip_geo_cache WHERE ip_address = ?", (ip,))
    cached = cursor.fetchone()
    if cached:
        conn.close()
        return {"country_code": cached["country_code"], "country_name": cached["country_name"], "city": cached["city"]}

    # Query fast ip-api
    try:
        import urllib.request
        req = urllib.request.Request(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city", headers={"User-Agent": "TernaryMessanger/1.0"})
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode())
            if data.get("status") == "success":
                cc = data.get("countryCode") or "IN"
                cn = data.get("country") or "India"
                city = data.get("city") or ""
                cursor.execute("INSERT OR REPLACE INTO ip_geo_cache (ip_address, country_code, country_name, city) VALUES (?, ?, ?, ?)", (ip, cc, cn, city))
                conn.commit()
                conn.close()
                return {"country_code": cc, "country_name": cn, "city": city}
    except Exception:
        pass

    conn.close()
    return {"country_code": "IN", "country_name": "India", "city": ""}

def get_current_user(token: str) -> Optional[str]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT username FROM sessions WHERE token = ?", (token,))
    s_row = cursor.fetchone()
    if not s_row:
        conn.close()
        return None
    username = s_row["username"]
    if username == "admin":
        conn.close()
        return "admin"
    cursor.execute("SELECT is_suspended, is_blocked FROM users WHERE username = ?", (username,))
    u_row = cursor.fetchone()
    conn.close()
    if not u_row or u_row["is_suspended"] or u_row["is_blocked"]:
        return None
    return username

def are_accepted_contacts(user_a: str, user_b: str) -> bool:
    if user_a == user_b:
        return True
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT status FROM contacts
        WHERE ((user_id = ? AND contact_id = ?) OR (user_id = ? AND contact_id = ?))
          AND status = 'accepted'
    """, (user_a, user_b, user_b, user_a))
    row = cursor.fetchone()
    conn.close()
    return row is not None

# =========================================================================
# SYSTEM & AUTH ENDPOINTS
# =========================================================================
@app.get("/api/status")
def get_system_status():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) AS total_users FROM users WHERE is_blocked = 0")
    total_users = cursor.fetchone()["total_users"]
    cursor.execute("SELECT COUNT(*) AS queued_msgs FROM messages WHERE status = 'queued'")
    queued_msgs = cursor.fetchone()["queued_msgs"]
    cursor.execute("SELECT COUNT(*) AS total_groups FROM groups")
    total_groups = cursor.fetchone()["total_groups"]
    conn.close()

    return {
        "status": "online",
        "service": "TernaryMessanger Blind Relay",
        "algorithm": "TernaryShield-V2 (Radix-3 Balanced Ternary ML-KEM-768)",
        "pqc_protected": True,
        "active_socket_users": len(manager.active_connections),
        "total_registered_users": total_users,
        "total_active_groups": total_groups,
        "queued_offline_messages": queued_msgs,
        "version": "1.0.0",
    }

@app.post("/api/auth/register")
async def register_user(req: RegisterRequest, request: Request):
    username = req.username.strip().lower()
    if not username or len(username) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 characters")

    client_ip = get_client_ip(request)

    conn = get_db()
    cursor = conn.cursor()

    # Anti-Sybil Defense: 1 User per IP Address (allow localhost for dev)
    if client_ip not in ("127.0.0.1", "::1", "localhost"):
        cursor.execute("SELECT username FROM ip_registrations WHERE ip_address = ?", (client_ip,))
        existing_ip = cursor.fetchone()
        if existing_ip:
            conn.close()
            raise HTTPException(
                status_code=429,
                detail=f"Registration restricted: An account (@{existing_ip['username']}) is already registered from this IP address ({client_ip}). Policy: Maximum 1 user per IP address is strictly enforced."
            )

    cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail=f"Username '@{username}' is already taken")

    pwd_hash = hash_password(req.password)
    display_name = req.display_name.strip() if req.display_name else username
    geo = resolve_ip_geo(client_ip)
    cursor.execute(
        "INSERT INTO users (username, display_name, password_hash, identity_key, fingerprint, registration_ip, country_code, country_name, city) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (username, display_name, pwd_hash, req.identity_key, req.fingerprint, client_ip, geo["country_code"], geo["country_name"], geo["city"]),
    )

    # Record IP registration
    cursor.execute("INSERT OR REPLACE INTO ip_registrations (ip_address, username) VALUES (?, ?)", (client_ip, username))

    # Insert One-Time Pre-Keys
    for pk in req.one_time_prekeys:
        cursor.execute(
            "INSERT INTO prekeys (username, key_id, public_key, is_used) VALUES (?, ?, ?, 0)",
            (username, pk.key_id, pk.public_key),
        )

    # Generate session token (strictly single active session concurrency)
    cursor.execute("DELETE FROM sessions WHERE username = ?", (username,))
    token = secrets.token_hex(32)
    cursor.execute("INSERT INTO sessions (token, username) VALUES (?, ?)", (token, username))
    conn.commit()
    conn.close()

    # Terminate any active socket on another device or window
    await manager.terminate_existing_sessions(username)

    return {
        "success": True,
        "token": token,
        "username": username,
        "display_name": display_name,
        "fingerprint": req.fingerprint,
    }

@app.post("/api/auth/login")
async def login_user(req: LoginRequest):
    username = req.username.strip().lower()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT username, display_name, password_hash, fingerprint, identity_key, is_suspended, is_blocked FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(
            status_code=404,
            detail=f"Account '@{username}' not found. Please click 'Create Account' to register."
        )

    if row["is_blocked"]:
        conn.close()
        raise HTTPException(status_code=403, detail="This account has been permanently blocked by the system administrator.")

    if row["is_suspended"]:
        conn.close()
        raise HTTPException(status_code=403, detail="This account is currently suspended by the system administrator.")

    if not verify_password(req.password, row["password_hash"]):
        conn.close()
        raise HTTPException(
            status_code=401,
            detail=f"Incorrect passphrase for '@{username}'. Please try again."
        )

    # Strictly single active session concurrency: revoke any prior session tokens
    cursor.execute("DELETE FROM sessions WHERE username = ?", (username,))
    token = secrets.token_hex(32)
    cursor.execute("INSERT INTO sessions (token, username) VALUES (?, ?)", (token, username))
    cursor.execute("UPDATE users SET last_seen = CURRENT_TIMESTAMP WHERE username = ?", (username,))
    conn.commit()
    conn.close()

    # Terminate any active socket on another device or window
    await manager.terminate_existing_sessions(username)

    return {
        "success": True,
        "token": token,
        "username": row["username"],
        "display_name": row["display_name"],
        "fingerprint": row["fingerprint"],
        "identity_key": row["identity_key"],
    }

# =========================================================================
# CONTACTS & INVITATIONS ENDPOINTS
# =========================================================================
@app.get("/api/contacts")
def list_contacts(token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    conn = get_db()
    cursor = conn.cursor()
    # Mutual accepted contacts only
    cursor.execute("""
        SELECT u.username, u.display_name, u.fingerprint, u.last_seen
        FROM users u
        JOIN contacts c ON (
            (c.user_id = ? AND c.contact_id = u.username AND c.status = 'accepted') OR
            (c.contact_id = ? AND c.user_id = u.username AND c.status = 'accepted')
        )
        WHERE u.is_blocked = 0 AND u.is_suspended = 0
        GROUP BY u.username
        ORDER BY u.display_name ASC
    """, (user, user))
    rows = cursor.fetchall()
    conn.close()

    contacts = []
    for r in rows:
        contacts.append({
            "username": r["username"],
            "display_name": r["display_name"],
            "fingerprint": r["fingerprint"],
            "is_online": manager.is_online(r["username"]),
            "last_seen": r["last_seen"],
        })

    return {"contacts": contacts}

@app.get("/api/contacts/requests")
def list_incoming_requests(token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT u.username, u.display_name, u.fingerprint, c.created_at
        FROM contacts c
        JOIN users u ON c.user_id = u.username
        WHERE c.contact_id = ? AND c.status = 'pending' AND u.is_blocked = 0 AND u.is_suspended = 0
        ORDER BY c.created_at DESC
    """, (user,))
    rows = cursor.fetchall()
    conn.close()

    requests = []
    for r in rows:
        requests.append({
            "username": r["username"],
            "display_name": r["display_name"],
            "fingerprint": r["fingerprint"],
            "is_online": manager.is_online(r["username"]),
            "created_at": r["created_at"],
        })

    return {"requests": requests}

@app.post("/api/contacts/request")
async def send_contact_request(req: ContactActionRequest, token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    target = req.target_username.strip().lower()
    if target == user:
        raise HTTPException(status_code=400, detail="Cannot add yourself as a contact")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT username, display_name, fingerprint FROM users WHERE username = ? AND is_blocked = 0", (target,))
    target_row = cursor.fetchone()
    if not target_row:
        conn.close()
        raise HTTPException(status_code=404, detail=f"User '@{target}' does not exist")

    # Check sender info
    cursor.execute("SELECT username, display_name, fingerprint FROM users WHERE username = ?", (user,))
    sender_row = cursor.fetchone()

    # Check existing contact relation
    cursor.execute("""
        SELECT id, user_id, contact_id, status FROM contacts
        WHERE (user_id = ? AND contact_id = ?) OR (user_id = ? AND contact_id = ?)
    """, (user, target, target, user))
    existing = cursor.fetchone()

    if existing:
        if existing["status"] == "accepted":
            conn.close()
            return {"success": True, "status": "accepted", "message": f"Already connected with @{target}"}
        elif existing["status"] == "pending":
            if existing["contact_id"] == user:
                # Target had already invited user! Auto-accept!
                cursor.execute("UPDATE contacts SET status = 'accepted', updated_at = CURRENT_TIMESTAMP WHERE id = ?", (existing["id"],))
                conn.commit()
                conn.close()
                await manager.send_personal_message({
                    "type": "contact_accepted",
                    "user": {"username": user, "display_name": sender_row["display_name"], "fingerprint": sender_row["fingerprint"]}
                }, target)
                return {"success": True, "status": "accepted", "message": f"Contact invitation mutually approved with @{target}!"}
            else:
                conn.close()
                return {"success": True, "status": "pending", "message": f"Invitation already sent to @{target}. Waiting for approval."}

    # Insert new pending contact invitation
    cursor.execute("INSERT INTO contacts (user_id, contact_id, status) VALUES (?, ?, 'pending')", (user, target))
    conn.commit()
    conn.close()

    # Push real-time notification to target
    await manager.send_personal_message({
        "type": "contact_invitation",
        "from": {
            "username": user,
            "display_name": sender_row["display_name"],
            "fingerprint": sender_row["fingerprint"],
        }
    }, target)

    return {"success": True, "status": "pending", "message": f"Invitation sent to @{target}!"}

@app.post("/api/contacts/respond")
async def respond_contact_request(req: ContactActionRequest, token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    target = req.target_username.strip().lower()
    action = req.action.lower()

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, status FROM contacts WHERE user_id = ? AND contact_id = ?", (target, user))
    existing = cursor.fetchone()

    if not existing:
        conn.close()
        raise HTTPException(status_code=404, detail="No pending invitation from this user")

    cursor.execute("SELECT username, display_name, fingerprint FROM users WHERE username = ?", (user,))
    user_row = cursor.fetchone()
    cursor.execute("SELECT username, display_name, fingerprint FROM users WHERE username = ?", (target,))
    target_row = cursor.fetchone()

    if action == "accept":
        cursor.execute("UPDATE contacts SET status = 'accepted', updated_at = CURRENT_TIMESTAMP WHERE id = ?", (existing["id"],))
        conn.commit()
        conn.close()

        # Notify target over WebSocket that their invitation was accepted
        await manager.send_personal_message({
            "type": "contact_accepted",
            "user": {
                "username": user,
                "display_name": user_row["display_name"],
                "fingerprint": user_row["fingerprint"],
                "is_online": True,
            }
        }, target)

        return {"success": True, "status": "accepted", "message": f"Approved contact request from @{target}"}
    else:
        cursor.execute("DELETE FROM contacts WHERE id = ?", (existing["id"],))
        conn.commit()
        conn.close()
        return {"success": True, "status": "declined", "message": f"Declined contact request from @{target}"}

@app.get("/api/users/search")
def search_users(q: str = Query(""), token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    query = q.strip().lower()
    if query.startswith("@"):
        query = query[1:]

    if not query:
        return {"results": []}

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT username, display_name, fingerprint, last_seen
        FROM users
        WHERE (username LIKE ? OR display_name LIKE ?) AND is_blocked = 0 AND is_suspended = 0
        LIMIT 20
    """, (f"%{query}%", f"%{query}%"))
    rows = cursor.fetchall()

    results = []
    for r in rows:
        target_name = r["username"]
        status = "self" if target_name == user else "none"

        if target_name != user:
            cursor.execute("""
                SELECT user_id, contact_id, status FROM contacts
                WHERE (user_id = ? AND contact_id = ?) OR (user_id = ? AND contact_id = ?)
            """, (user, target_name, target_name, user))
            c_row = cursor.fetchone()
            if c_row:
                if c_row["status"] == "accepted":
                    status = "accepted"
                elif c_row["status"] == "pending":
                    status = "pending_sent" if c_row["user_id"] == user else "pending_received"
                elif c_row["status"] == "blocked":
                    status = "blocked"

        results.append({
            "username": r["username"],
            "display_name": r["display_name"],
            "fingerprint": r["fingerprint"],
            "is_online": manager.is_online(r["username"]),
            "contact_status": status,
        })
    conn.close()

    return {"results": results}

# Backwards compatibility alias for directory
@app.get("/api/users")
def list_users(token: str = Query(...)):
    return list_contacts(token)

@app.get("/api/keys/{target_user}/prekey")
def claim_prekey(target_user: str, token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    target = target_user.strip().lower()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT identity_key, fingerprint FROM users WHERE username = ? AND is_blocked = 0", (target,))
    user_row = cursor.fetchone()
    if not user_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Target user not found")

    conn.close()
    return {
        "username": target,
        "identity_key": user_row["identity_key"],
        "fingerprint": user_row["fingerprint"],
        "key_id": 0,
        "prekey": user_row["identity_key"],
    }

# =========================================================================
# POST-QUANTUM GROUP CHAT ENDPOINTS
# =========================================================================
@app.post("/api/groups/create")
async def create_group(req: CreateGroupRequest, token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    group_name = req.group_name.strip()
    if not group_name:
        raise HTTPException(status_code=400, detail="Group name cannot be empty")

    group_id = f"grp_{secrets.token_hex(8)}"
    members = list(set([m.strip().lower() for m in req.members] + [user]))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO groups (group_id, group_name, creator) VALUES (?, ?, ?)", (group_id, group_name, user))

    for m in members:
        cursor.execute("SELECT username FROM users WHERE username = ? AND is_blocked = 0", (m,))
        if cursor.fetchone():
            role = "admin" if m == user else "member"
            cursor.execute("INSERT INTO group_members (group_id, username, role) VALUES (?, ?, ?)", (group_id, m, role))

    conn.commit()
    conn.close()

    # Broadcast to all member sockets
    for m in members:
        if m != user:
            await manager.send_personal_message({
                "type": "group_invite",
                "group": {
                    "group_id": group_id,
                    "group_name": group_name,
                    "creator": user,
                    "members_count": len(members),
                }
            }, m)

    return {
        "success": True,
        "group_id": group_id,
        "group_name": group_name,
        "members": members,
    }

@app.get("/api/groups")
def list_groups(token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT g.group_id, g.group_name, g.creator, g.created_at,
               (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.group_id) AS members_count
        FROM groups g
        JOIN group_members m ON g.group_id = m.group_id
        WHERE m.username = ?
        ORDER BY g.created_at DESC
    """, (user,))
    rows = cursor.fetchall()
    conn.close()

    groups = []
    for r in rows:
        groups.append({
            "group_id": r["group_id"],
            "group_name": r["group_name"],
            "creator": r["creator"],
            "members_count": r["members_count"],
            "created_at": r["created_at"],
        })

    return {"groups": groups}

@app.get("/api/groups/{group_id}/members")
def get_group_members(group_id: str, token: str = Query(...)):
    user = get_current_user(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    conn = get_db()
    cursor = conn.cursor()
    # Verify user is a member
    cursor.execute("SELECT 1 FROM group_members WHERE group_id = ? AND username = ?", (group_id, user))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=403, detail="Not a member of this group")

    cursor.execute("""
        SELECT u.username, u.display_name, u.identity_key, u.fingerprint, gm.role
        FROM group_members gm
        JOIN users u ON gm.username = u.username
        WHERE gm.group_id = ? AND u.is_blocked = 0 AND u.is_suspended = 0
    """, (group_id,))
    rows = cursor.fetchall()
    conn.close()

    members = []
    for r in rows:
        members.append({
            "username": r["username"],
            "display_name": r["display_name"],
            "identity_key": r["identity_key"],
            "fingerprint": r["fingerprint"],
            "role": r["role"],
            "is_online": manager.is_online(r["username"]),
        })

    return {"group_id": group_id, "members": members}

# =========================================================================
# ENCRYPTED FILE & MEDIA STORAGE (Zero-Knowledge, 100GB Cap, 7-Day TTL)
# =========================================================================
@app.post("/api/files/upload")
async def upload_encrypted_file(file: UploadFile = File(...), token: str = Form(...)):
    username = get_current_user(token)
    if not username:
        raise HTTPException(status_code=401, detail="Unauthorized")

    content = await file.read()
    file_size = len(content)

    if file_size > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413, 
            detail=f"Encrypted payload exceeds maximum size limit of {MAX_FILE_SIZE // (1024*1024)} MB"
        )

    conn = get_db()
    cursor = conn.cursor()

    # Check 100GB storage quota
    cursor.execute("SELECT COALESCE(SUM(file_size), 0) AS total_used FROM encrypted_files WHERE status = 'active'")
    total_used = cursor.fetchone()["total_used"]
    if total_used + file_size > MAX_TOTAL_STORAGE:
        conn.close()
        raise HTTPException(
            status_code=507, 
            detail="Storage quota exceeded (100 GB cap). Sovereign vault storage full."
        )

    file_id = str(uuid.uuid4())
    save_path = UPLOADS_DIR / f"{file_id}.enc"
    with open(save_path, "wb") as f:
        f.write(content)

    file_hash = hashlib.sha256(content).hexdigest()
    cursor.execute(
        "INSERT INTO encrypted_files (file_id, uploader, file_size, file_hash, status) VALUES (?, ?, ?, ?, 'active')",
        (file_id, username, file_size, file_hash)
    )
    conn.commit()
    conn.close()

    return {"file_id": file_id, "file_size": file_size, "file_hash": file_hash}

@app.get("/api/files/{file_id}")
def download_encrypted_file(file_id: str, token: str = Query(...)):
    username = get_current_user(token)
    if not username:
        raise HTTPException(status_code=401, detail="Unauthorized")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT file_id, file_size, status, created_at FROM encrypted_files WHERE file_id = ?", (file_id,))
    row = cursor.fetchone()
    conn.close()

    if not row or row["status"] != "active":
        raise HTTPException(status_code=410, detail="File expired and removed from sovereign server (7-day retention limit)")

    file_path = UPLOADS_DIR / f"{file_id}.enc"
    if not file_path.exists():
        raise HTTPException(status_code=410, detail="File no longer exists on sovereign server")

    return FileResponse(str(file_path), media_type="application/octet-stream", filename=f"{file_id}.enc")

# =========================================================================
# ADMIN PORTAL ENDPOINTS
# =========================================================================
@app.post("/api/admin/login")
def admin_login(req: AdminLoginRequest):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT username, password_hash FROM admin_users WHERE username = ?", (req.username.strip(),))
    row = cursor.fetchone()

    if not row or not verify_password(req.password, row["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid admin credentials")

    admin_token = secrets.token_hex(32)
    # Store in sessions table under 'admin'
    cursor.execute("INSERT INTO sessions (token, username) VALUES (?, ?)", (admin_token, row["username"]))
    conn.commit()
    conn.close()

    return {"success": True, "admin_token": admin_token, "username": row["username"]}

@app.get("/api/admin/stats")
def get_admin_stats(token: str = Query(...)):
    user = get_current_user(token)
    if user != "admin":
        raise HTTPException(status_code=403, detail="Forbidden: Admin access required")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) AS total_users FROM users")
    total_users = cursor.fetchone()["total_users"]
    cursor.execute("SELECT COUNT(*) AS suspended FROM users WHERE is_suspended = 1")
    suspended = cursor.fetchone()["suspended"]
    cursor.execute("SELECT COUNT(*) AS blocked FROM users WHERE is_blocked = 1")
    blocked = cursor.fetchone()["blocked"]
    cursor.execute("SELECT COUNT(*) AS total_groups FROM groups")
    total_groups = cursor.fetchone()["total_groups"]
    cursor.execute("SELECT COUNT(*) AS queued_msgs FROM messages WHERE status = 'queued'")
    queued_msgs = cursor.fetchone()["queued_msgs"]
    
    # Message KPI counts
    cursor.execute("SELECT COUNT(*) AS total_sent FROM messages")
    total_sent = cursor.fetchone()["total_sent"]
    cursor.execute("SELECT COUNT(*) AS total_delivered FROM messages WHERE status IN ('delivered', 'read')")
    total_delivered = cursor.fetchone()["total_delivered"]
    cursor.execute("SELECT COUNT(*) AS total_read FROM messages WHERE status = 'read'")
    total_read = cursor.fetchone()["total_read"]
    conn.close()

    return {
        "total_users": total_users,
        "active_sockets": len(manager.active_connections),
        "total_groups": total_groups,
        "total_sent": total_sent,
        "total_delivered": total_delivered,
        "total_read": total_read,
        "queued_messages": queued_msgs,
        "suspended_users": suspended,
        "blocked_users": blocked,
    }

@app.get("/api/admin/users")
def get_admin_users(token: str = Query(...)):
    user = get_current_user(token)
    if user != "admin":
        raise HTTPException(status_code=403, detail="Forbidden: Admin access required")

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT 
            u.username,
            u.display_name,
            u.fingerprint,
            u.registration_ip,
            COALESCE(u.country_code, 'IN') AS country_code,
            COALESCE(u.country_name, 'India') AS country_name,
            COALESCE(u.city, '') AS city,
            u.is_suspended,
            u.is_blocked,
            u.created_at,
            u.last_seen,
            COUNT(m.msg_id) AS messages_sent,
            SUM(CASE WHEN m.status IN ('delivered', 'read') THEN 1 ELSE 0 END) AS messages_delivered,
            SUM(CASE WHEN m.status = 'read' THEN 1 ELSE 0 END) AS messages_read
        FROM users u
        LEFT JOIN messages m ON u.username = m.sender
        GROUP BY u.username
        ORDER BY messages_sent DESC, u.created_at DESC
    """)
    rows = cursor.fetchall()
    conn.close()

    users_list = []
    countries_map = {}

    for r in rows:
        cc = r["country_code"] or "IN"
        cn = r["country_name"] or "India"
        flag = get_flag_emoji(cc)

        if cc not in countries_map:
            countries_map[cc] = {
                "country_code": cc,
                "country_name": cn,
                "flag": flag,
                "count": 0
            }
        countries_map[cc]["count"] += 1

        users_list.append({
            "username": r["username"],
            "display_name": r["display_name"],
            "fingerprint": r["fingerprint"],
            "registration_ip": r["registration_ip"] or "Unknown",
            "country_code": cc,
            "country_name": cn,
            "city": r["city"] or "",
            "flag": flag,
            "messages_sent": int(r["messages_sent"] or 0),
            "messages_delivered": int(r["messages_delivered"] or 0),
            "messages_read": int(r["messages_read"] or 0),
            "is_suspended": bool(r["is_suspended"]),
            "is_blocked": bool(r["is_blocked"]),
            "is_online": manager.is_online(r["username"]),
            "created_at": r["created_at"],
            "last_seen": r["last_seen"],
        })

    countries_list = sorted(countries_map.values(), key=lambda x: x["count"], reverse=True)

    return {
        "users": users_list,
        "countries": countries_list,
    }

@app.post("/api/admin/users/{target_user}/action")
async def admin_user_action(target_user: str, req: AdminActionRequest, token: str = Query(...)):
    user = get_current_user(token)
    if user != "admin":
        raise HTTPException(status_code=403, detail="Forbidden: Admin access required")

    target = target_user.strip().lower()
    if target == "admin":
        raise HTTPException(status_code=400, detail="Cannot alter master admin account")

    action = req.action.lower()
    conn = get_db()
    cursor = conn.cursor()

    if action == "suspend":
        cursor.execute("UPDATE users SET is_suspended = 1 WHERE username = ?", (target,))
        await manager.disconnect_all(target)
    elif action == "reactivate":
        cursor.execute("UPDATE users SET is_suspended = 0, is_blocked = 0 WHERE username = ?", (target,))
    elif action == "block":
        cursor.execute("UPDATE users SET is_blocked = 1 WHERE username = ?", (target,))
        await manager.disconnect_all(target)
    elif action == "delete":
        cursor.execute("DELETE FROM users WHERE username = ?", (target,))
        cursor.execute("DELETE FROM contacts WHERE user_id = ? OR contact_id = ?", (target, target))
        cursor.execute("DELETE FROM sessions WHERE username = ?", (target,))
        cursor.execute("DELETE FROM ip_registrations WHERE username = ?", (target,))
        await manager.disconnect_all(target)
    elif action == "reset_ip":
        cursor.execute("DELETE FROM ip_registrations WHERE username = ?", (target,))
    else:
        conn.close()
        raise HTTPException(status_code=400, detail=f"Unknown action '{action}'")

    conn.commit()
    conn.close()

    return {"success": True, "username": target, "action": action}

# =========================================================================
# WEBSOCKET REAL-TIME BLIND RELAY
# =========================================================================
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str = Query(...)):
    username = get_current_user(token)
    if not username:
        await websocket.close(code=1008)  # Policy Violation / Suspended / Invalid
        return

    await manager.connect(username, websocket)
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET last_seen = CURRENT_TIMESTAMP WHERE username = ?", (username,))

    # 1. Fetch queued 1-on-1 offline messages
    cursor.execute("SELECT * FROM messages WHERE recipient = ? AND status = 'queued' ORDER BY created_at ASC", (username,))
    queued_1on1 = [dict(r) for r in cursor.fetchall()]

    # 2. Fetch queued group offline messages
    cursor.execute("SELECT * FROM group_messages WHERE recipient = ? AND status = 'queued' ORDER BY created_at ASC", (username,))
    queued_group = [dict(r) for r in cursor.fetchall()]

    conn.commit()
    conn.close()

    # Broadcast online presence
    await manager.broadcast({"type": "presence", "username": username, "status": "online"}, exclude=username)

    try:
        # Drain queued 1-on-1 offline messages
        for qm in queued_1on1:
            payload = {
                "type": "message",
                "msg_id": qm["msg_id"],
                "sender": qm["sender"],
                "recipient": qm["recipient"],
                "key_id": qm["key_id"],
                "ct_pqc": qm["ct_pqc"],
                "iv": qm["iv"],
                "ciphertext": qm["ciphertext"],
                "created_at": qm["created_at"],
                "is_offline_drained": True,
            }
            delivered = await manager.send_personal_message(payload, username)
            if delivered:
                c_db = get_db()
                c_cur = c_db.cursor()
                c_cur.execute("UPDATE messages SET status = 'delivered' WHERE msg_id = ?", (qm["msg_id"],))
                c_db.commit()
                c_db.close()
                await manager.send_personal_message({
                    "type": "delivery_receipt",
                    "msg_id": qm["msg_id"],
                    "recipient": username,
                    "status": "delivered",
                }, qm["sender"])

        # Drain queued group offline messages
        for qg in queued_group:
            payload = {
                "type": "group_message",
                "msg_id": qg["msg_id"],
                "group_id": qg["group_id"],
                "sender": qg["sender"],
                "ct_pqc": qg["ct_pqc"],
                "iv": qg["iv"],
                "ciphertext": qg["ciphertext"],
                "created_at": qg["created_at"],
                "is_offline_drained": True,
            }
            delivered = await manager.send_personal_message(payload, username)
            if delivered:
                c_db = get_db()
                c_cur = c_db.cursor()
                c_cur.execute("UPDATE group_messages SET status = 'delivered' WHERE id = ?", (qg["id"],))
                c_db.commit()
                c_db.close()

        # Listen for real-time events
        while True:
            text_data = await websocket.receive_text()
            data = json.loads(text_data)
            event_type = data.get("type")

            # -----------------------------------------------------------------
            # 1-on-1 PQC MESSAGE
            # -----------------------------------------------------------------
            if event_type == "message":
                recipient = data.get("recipient", "").strip().lower()
                msg_id = data.get("msg_id") or str(uuid.uuid4())
                ct_pqc = data.get("ct_pqc")
                iv = data.get("iv")
                ciphertext = data.get("ciphertext")
                key_id = data.get("key_id", 0)

                # Security check: Mutual Contact Acceptance Required!
                if not are_accepted_contacts(username, recipient):
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "msg_id": msg_id,
                        "recipient": recipient,
                        "detail": f"Delivery blocked: You and @{recipient} must accept mutual contact invitations before exchanging messages.",
                    }))
                    continue

                packet = {
                    "type": "message",
                    "msg_id": msg_id,
                    "sender": username,
                    "recipient": recipient,
                    "key_id": key_id,
                    "ct_pqc": ct_pqc,
                    "iv": iv,
                    "ciphertext": ciphertext,
                }

                # Attempt instant delivery
                delivered = await manager.send_personal_message(packet, recipient)
                status = "delivered" if delivered else "queued"

                # Persist in DB
                c_db = get_db()
                c_cur = c_db.cursor()
                c_cur.execute(
                    "INSERT INTO messages (msg_id, sender, recipient, key_id, ct_pqc, iv, ciphertext, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (msg_id, username, recipient, key_id, ct_pqc, iv, ciphertext, status),
                )
                c_db.commit()
                c_db.close()

                # Send ACK to sender
                await websocket.send_text(json.dumps({
                    "type": "ack",
                    "msg_id": msg_id,
                    "recipient": recipient,
                    "status": status,
                }))

            # -----------------------------------------------------------------
            # MULTI-PARTY POST-QUANTUM GROUP MESSAGE
            # -----------------------------------------------------------------
            elif event_type == "group_message":
                group_id = data.get("group_id")
                msg_id = data.get("msg_id") or str(uuid.uuid4())
                iv = data.get("iv")
                ciphertext = data.get("ciphertext")
                recipients_bundles = data.get("recipients", [])  # list of {username, ct_pqc}

                # Verify sender is in group
                c_db = get_db()
                c_cur = c_db.cursor()
                c_cur.execute("SELECT 1 FROM group_members WHERE group_id = ? AND username = ?", (group_id, username))
                is_member = c_cur.fetchone()
                if not is_member:
                    c_db.close()
                    continue

                # Relay to each group member with their personalized PQC encapsulation
                for r in recipients_bundles:
                    target_member = r.get("username")
                    if target_member == username:
                        continue

                    ct_pqc_for_member = r.get("ct_pqc")
                    packet = {
                        "type": "group_message",
                        "msg_id": msg_id,
                        "group_id": group_id,
                        "sender": username,
                        "ct_pqc": ct_pqc_for_member,
                        "iv": iv,
                        "ciphertext": ciphertext,
                    }

                    delivered = await manager.send_personal_message(packet, target_member)
                    status = "delivered" if delivered else "queued"

                    if not delivered:
                        # Queue for offline delivery
                        c_cur.execute(
                            "INSERT INTO group_messages (msg_id, group_id, sender, recipient, ct_pqc, iv, ciphertext, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (msg_id, group_id, username, target_member, ct_pqc_for_member, iv, ciphertext, status),
                        )

                c_db.commit()
                c_db.close()

                # ACK sender
                await websocket.send_text(json.dumps({
                    "type": "group_ack",
                    "msg_id": msg_id,
                    "group_id": group_id,
                    "status": "delivered",
                }))

            elif event_type == "read_receipt":
                msg_id = data.get("msg_id")
                sender = data.get("sender")
                c_db = get_db()
                c_cur = c_db.cursor()
                c_cur.execute("UPDATE messages SET status = 'read' WHERE msg_id = ?", (msg_id,))
                c_db.commit()
                c_db.close()

                await manager.send_personal_message({
                    "type": "read_receipt",
                    "msg_id": msg_id,
                    "reader": username,
                    "status": "read",
                }, sender)

            elif event_type == "typing":
                recipient = data.get("recipient")
                await manager.send_personal_message({
                    "type": "typing",
                    "sender": username,
                    "is_typing": data.get("is_typing", False),
                }, recipient)

            # -----------------------------------------------------------------
            # P2P WEBRTC VOICE CALLING (Zero Media Bandwidth on Netcup)
            # -----------------------------------------------------------------
            elif event_type == "call_offer":
                recipient = data.get("recipient")
                await manager.send_personal_message({
                    "type": "call_offer",
                    "sender": username,
                    "sdp": data.get("sdp"),
                    "call_id": data.get("call_id"),
                    "is_group": data.get("is_group", False),
                    "group_id": data.get("group_id"),
                }, recipient)

            elif event_type == "call_answer":
                recipient = data.get("recipient")
                await manager.send_personal_message({
                    "type": "call_answer",
                    "sender": username,
                    "sdp": data.get("sdp"),
                    "call_id": data.get("call_id"),
                }, recipient)

            elif event_type == "ice_candidate":
                recipient = data.get("recipient")
                await manager.send_personal_message({
                    "type": "ice_candidate",
                    "sender": username,
                    "candidate": data.get("candidate"),
                    "call_id": data.get("call_id"),
                }, recipient)

            elif event_type == "call_hangup":
                recipient = data.get("recipient")
                if recipient:
                    await manager.send_personal_message({
                        "type": "call_hangup",
                        "sender": username,
                        "call_id": data.get("call_id"),
                        "reason": data.get("reason", "Call ended"),
                    }, recipient)

            elif event_type == "call_reject":
                recipient = data.get("recipient")
                if recipient:
                    await manager.send_personal_message({
                        "type": "call_reject",
                        "sender": username,
                        "call_id": data.get("call_id"),
                    }, recipient)

            elif event_type == "group_call_join":
                group_id = data.get("group_id")
                c_db = get_db()
                c_cur = c_db.cursor()
                c_cur.execute("SELECT 1 FROM group_members WHERE group_id = ? AND username = ?", (group_id, username))
                is_mem = c_cur.fetchone()
                c_db.close()
                if is_mem:
                    peers = manager.join_group_call(group_id, username)
                    await websocket.send_text(json.dumps({
                        "type": "group_call_peers",
                        "group_id": group_id,
                        "peers": peers,
                    }))
                    for peer in peers:
                        await manager.send_personal_message({
                            "type": "group_call_peer_joined",
                            "group_id": group_id,
                            "peer": username,
                        }, peer)

            elif event_type == "group_call_leave":
                group_id = data.get("group_id")
                manager.leave_group_call(group_id, username)
                peers = manager.group_call_rooms.get(group_id, set())
                for peer in list(peers):
                    await manager.send_personal_message({
                        "type": "group_call_peer_left",
                        "group_id": group_id,
                        "peer": username,
                    }, peer)

    except WebSocketDisconnect:
        manager.disconnect(username, websocket)
        await manager.broadcast({"type": "presence", "username": username, "status": "offline"}, exclude=username)
    except Exception:
        manager.disconnect(username, websocket)

# =========================================================================
# STATIC FILES SERVING (WEB CLIENT & ADMIN PORTAL)
# =========================================================================
WEB_DIR = Path(__file__).parent.parent / "web"
if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

@app.get("/")
def serve_root():
    index_file = WEB_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {"message": "TernaryMessanger Backend API running. Web client not found."}

@app.get("/admin")
def serve_admin():
    admin_file = WEB_DIR / "admin.html"
    if admin_file.exists():
        return FileResponse(str(admin_file))
    return {"message": "Admin Portal UI not found."}

@app.get("/robots.txt")
def serve_robots():
    robots_file = WEB_DIR / "robots.txt"
    if robots_file.exists():
        return FileResponse(str(robots_file), media_type="text/plain")
    return PlainTextResponse("User-agent: *\nDisallow: /static/\nDisallow: /admin\nDisallow: /api/\nDisallow: /ws\n")
