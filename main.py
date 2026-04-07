from fastapi import FastAPI, HTTPException, Depends
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Dict, List
import hashlib, secrets, json, os
import psycopg2
from psycopg2.extras import RealDictCursor

app = FastAPI(title="Controllo di Gestione")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

SESSIONS: Dict[str, str] = {}  # token -> user_id
DATABASE_URL = os.environ.get("DATABASE_URL", "")

def get_db():
    conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
    return conn

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def new_id():
    return secrets.token_hex(6)

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, name TEXT, username TEXT UNIQUE,
            password TEXT, role TEXT DEFAULT 'user'
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS user_sections (
            user_id TEXT, section_id TEXT, PRIMARY KEY(user_id, section_id)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS sections (
            id TEXT PRIMARY KEY, name TEXT, type TEXT, line_id TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS revenue_lines (
            id TEXT PRIMARY KEY, name TEXT, description TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS criteria (
            section_id TEXT PRIMARY KEY, method TEXT, pcts TEXT DEFAULT '{}'
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS entries (
            month TEXT, section_id TEXT, value FLOAT DEFAULT 0,
            PRIMARY KEY(month, section_id)
        )
    """)
    c.execute("SELECT id FROM users WHERE username='admin'")
    if not c.fetchone():
        c.execute("INSERT INTO users VALUES (%s,%s,%s,%s,%s)",
                  ('admin', 'Amministratore', 'admin', hash_pw('admin123'), 'admin'))
    conn.commit()
    conn.close()

init_db()

security = HTTPBearer(auto_error=False)

def get_current_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    token = creds.credentials if creds else None
    if not token or token not in SESSIONS:
        raise HTTPException(status_code=401, detail="Non autenticato")
    uid = SESSIONS[token]
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE id=%s", (uid,))
    user = c.fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=401, detail="Utente non trovato")
    return dict(user)

def require_admin(user=Depends(get_current_user)):
    if user['role'] != 'admin':
        raise HTTPException(status_code=403, detail="Solo admin")
    return user

# ── AUTH ──────────────────────────────────────────────────────────────────────

class LoginReq(BaseModel):
    username: str
    password: str

@app.post("/api/login")
def login(req: LoginReq):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username=%s AND password=%s",
              (req.username, hash_pw(req.password)))
    user = c.fetchone()
    if not user:
        conn.close()
        raise HTTPException(status_code=401, detail="Credenziali non valide")
    u = dict(user)
    c.execute("SELECT section_id FROM user_sections WHERE user_id=%s", (u['id'],))
    u['sections'] = [r['section_id'] for r in c.fetchall()]
    conn.close()
    token = secrets.token_hex(32)
    SESSIONS[token] = u['id']
    return {"token": token, "user": u}

@app.post("/api/logout")
def logout(creds: HTTPAuthorizationCredentials = Depends(security)):
    if creds and creds.credentials in SESSIONS:
        del SESSIONS[creds.credentials]
    return {"ok": True}

# ── USERS ─────────────────────────────────────────────────────────────────────

class UserCreate(BaseModel):
    name: str
    username: str
    password: str
    sections: List[str] = []

@app.get("/api/users")
def list_users(admin=Depends(require_admin)):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT id,name,username,role FROM users")
    users = [dict(u) for u in c.fetchall()]
    for u in users:
        c.execute("SELECT section_id FROM user_sections WHERE user_id=%s", (u['id'],))
        u['sections'] = [r['section_id'] for r in c.fetchall()]
    conn.close()
    return users

@app.post("/api/users")
def create_user(req: UserCreate, admin=Depends(require_admin)):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT id FROM users WHERE username=%s", (req.username,))
    if c.fetchone():
        conn.close()
        raise HTTPException(400, "Username già esistente")
    uid = new_id()
    c.execute("INSERT INTO users VALUES (%s,%s,%s,%s,%s)",
              (uid, req.name, req.username, hash_pw(req.password), 'user'))
    for sid in req.sections:
        c.execute("INSERT INTO user_sections VALUES (%s,%s) ON CONFLICT DO NOTHING", (uid, sid))
    conn.commit()
    conn.close()
    return {"id": uid}

@app.put("/api/users/{uid}/sections")
def update_user_sections(uid: str, sections: List[str], admin=Depends(require_admin)):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM user_sections WHERE user_id=%s", (uid,))
    for sid in sections:
        c.execute("INSERT INTO user_sections VALUES (%s,%s) ON CONFLICT DO NOTHING", (uid, sid))
    conn.commit()
    conn.close()
    return {"ok": True}

@app.delete("/api/users/{uid}")
def delete_user(uid: str, admin=Depends(require_admin)):
    if uid == 'admin':
        raise HTTPException(400, "Non puoi eliminare admin")
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM users WHERE id=%s", (uid,))
    c.execute("DELETE FROM user_sections WHERE user_id=%s", (uid,))
    conn.commit()
    conn.close()
    return {"ok": True}

# ── REVENUE LINES ─────────────────────────────────────────────────────────────

class LineCreate(BaseModel):
    name: str
    description: str = ""

@app.get("/api/lines")
def list_lines(user=Depends(get_current_user)):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM revenue_lines")
    lines = [dict(l) for l in c.fetchall()]
    conn.close()
    return lines

@app.post("/api/lines")
def create_line(req: LineCreate, admin=Depends(require_admin)):
    conn = get_db()
    c = conn.cursor()
    lid = new_id()
    c.execute("INSERT INTO revenue_lines VALUES (%s,%s,%s)", (lid, req.name, req.description))
    conn.commit()
    conn.close()
    return {"id": lid}

@app.delete("/api/lines/{lid}")
def delete_line(lid: str, admin=Depends(require_admin)):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM revenue_lines WHERE id=%s", (lid,))
    conn.commit()
    conn.close()
    return {"ok": True}

# ── SECTIONS ──────────────────────────────────────────────────────────────────

class SectionCreate(BaseModel):
    name: str
    type: str
    line_id: str = ""

@app.get("/api/sections")
def list_sections(user=Depends(get_current_user)):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM sections")
    secs = [dict(s) for s in c.fetchall()]
    conn.close()
    return secs

@app.post("/api/sections")
def create_section(req: SectionCreate, admin=Depends(require_admin)):
    conn = get_db()
    c = conn.cursor()
    sid = new_id()
    c.execute("INSERT INTO sections VALUES (%s,%s,%s,%s)", (sid, req.name, req.type, req.line_id))
    conn.commit()
    conn.close()
    return {"id": sid}

@app.delete("/api/sections/{sid}")
def delete_section(sid: str, admin=Depends(require_admin)):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM sections WHERE id=%s", (sid,))
    c.execute("DELETE FROM criteria WHERE section_id=%s", (sid,))
    c.execute("DELETE FROM user_sections WHERE section_id=%s", (sid,))
    conn.commit()
    conn.close()
    return {"ok": True}

# ── CRITERIA ──────────────────────────────────────────────────────────────────

class CriterionSave(BaseModel):
    method: str
    pcts: Dict[str, float] = {}

@app.get("/api/criteria")
def list_criteria(user=Depends(get_current_user)):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM criteria")
    rows = c.fetchall()
    conn.close()
    return [{"section_id": r['section_id'], "method": r['method'],
             "pcts": json.loads(r['pcts'])} for r in rows]

@app.put("/api/criteria/{sid}")
def save_criterion(sid: str, req: CriterionSave, admin=Depends(require_admin)):
    conn = get_db()
    c = conn.cursor()
    c.execute("""INSERT INTO criteria VALUES (%s,%s,%s)
                 ON CONFLICT (section_id) DO UPDATE SET method=%s, pcts=%s""",
              (sid, req.method, json.dumps(req.pcts), req.method, json.dumps(req.pcts)))
    conn.commit()
    conn.close()
    return {"ok": True}

# ── ENTRIES ───────────────────────────────────────────────────────────────────

@app.get("/api/entries/{month}")
def get_entries(month: str, user=Depends(get_current_user)):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT section_id, value FROM entries WHERE month=%s", (month,))
    rows = c.fetchall()
    conn.close()
    return {r['section_id']: r['value'] for r in rows}

class EntrySave(BaseModel):
    values: Dict[str, float]

@app.post("/api/entries/{month}")
def save_entries(month: str, req: EntrySave, user=Depends(get_current_user)):
    conn = get_db()
    c = conn.cursor()
    for sid, val in req.values.items():
        c.execute("""INSERT INTO entries VALUES (%s,%s,%s)
                     ON CONFLICT (month, section_id) DO UPDATE SET value=%s""",
                  (month, sid, val, val))
    conn.commit()
    conn.close()
    return {"ok": True}

# ── FRONTEND ──────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    with open("index.html", "r") as f:
        return f.read()
