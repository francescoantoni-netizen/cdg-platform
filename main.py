from fastapi import FastAPI, HTTPException, Depends
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Dict, List
import hashlib, secrets, json, os
import asyncpg

app = FastAPI(title="Controllo di Gestione")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

SESSIONS: Dict[str, str] = {}
DATABASE_URL = os.environ.get("DATABASE_URL", "")
pool = None

async def get_pool():
    global pool
    if pool is None:
        url = DATABASE_URL.replace("postgres://", "postgresql://")
        pool = await asyncpg.create_pool(url)
    return pool

@app.on_event("startup")
async def startup():
    p = await get_pool()
    async with p.acquire() as conn:
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY, name TEXT, username TEXT UNIQUE,
                password TEXT, role TEXT DEFAULT 'user'
            )
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS user_sections (
                user_id TEXT, section_id TEXT, PRIMARY KEY(user_id, section_id)
            )
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS sections (
                id TEXT PRIMARY KEY, name TEXT, type TEXT, line_id TEXT
            )
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS revenue_lines (
                id TEXT PRIMARY KEY, name TEXT, description TEXT
            )
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS criteria (
                section_id TEXT PRIMARY KEY, method TEXT, pcts TEXT DEFAULT '{}'
            )
        """)
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS entries (
                month TEXT, section_id TEXT, value FLOAT DEFAULT 0,
                PRIMARY KEY(month, section_id)
            )
        """)
        existing = await conn.fetchrow("SELECT id FROM users WHERE username='admin'")
        if not existing:
            await conn.execute(
                "INSERT INTO users VALUES ($1,$2,$3,$4,$5)",
                'admin', 'Amministratore', 'admin',
                hashlib.sha256('admin123'.encode()).hexdigest(), 'admin'
            )

def hash_pw(pw): return hashlib.sha256(pw.encode()).hexdigest()
def new_id(): return secrets.token_hex(6)

security = HTTPBearer(auto_error=False)

async def get_current_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    token = creds.credentials if creds else None
    if not token or token not in SESSIONS:
        raise HTTPException(status_code=401, detail="Non autenticato")
    uid = SESSIONS[token]
    p = await get_pool()
    async with p.acquire() as conn:
        user = await conn.fetchrow("SELECT * FROM users WHERE id=$1", uid)
    if not user:
        raise HTTPException(status_code=401, detail="Utente non trovato")
    return dict(user)

async def require_admin(user=Depends(get_current_user)):
    if user['role'] != 'admin':
        raise HTTPException(status_code=403, detail="Solo admin")
    return user

class LoginReq(BaseModel):
    username: str
    password: str

@app.post("/api/login")
async def login(req: LoginReq):
    p = await get_pool()
    async with p.acquire() as conn:
        user = await conn.fetchrow(
            "SELECT * FROM users WHERE username=$1 AND password=$2",
            req.username, hash_pw(req.password)
        )
        if not user:
            raise HTTPException(status_code=401, detail="Credenziali non valide")
        u = dict(user)
        secs = await conn.fetch("SELECT section_id FROM user_sections WHERE user_id=$1", u['id'])
        u['sections'] = [r['section_id'] for r in secs]
    token = secrets.token_hex(32)
    SESSIONS[token] = u['id']
    return {"token": token, "user": u}

@app.post("/api/logout")
async def logout(creds: HTTPAuthorizationCredentials = Depends(security)):
    if creds and creds.credentials in SESSIONS:
        del SESSIONS[creds.credentials]
    return {"ok": True}

class UserCreate(BaseModel):
    name: str; username: str; password: str; sections: List[str] = []

@app.get("/api/users")
async def list_users(admin=Depends(require_admin)):
    p = await get_pool()
    async with p.acquire() as conn:
        users = [dict(u) for u in await conn.fetch("SELECT id,name,username,role FROM users")]
        for u in users:
            secs = await conn.fetch("SELECT section_id FROM user_sections WHERE user_id=$1", u['id'])
            u['sections'] = [r['section_id'] for r in secs]
    return users

@app.post("/api/users")
async def create_user(req: UserCreate, admin=Depends(require_admin)):
    p = await get_pool()
    async with p.acquire() as conn:
        existing = await conn.fetchrow("SELECT id FROM users WHERE username=$1", req.username)
        if existing:
            raise HTTPException(400, "Username già esistente")
        uid = new_id()
        await conn.execute("INSERT INTO users VALUES ($1,$2,$3,$4,$5)",
                           uid, req.name, req.username, hash_pw(req.password), 'user')
        for sid in req.sections:
            await conn.execute(
                "INSERT INTO user_sections VALUES ($1,$2) ON CONFLICT DO NOTHING", uid, sid)
    return {"id": uid}

@app.put("/api/users/{uid}/sections")
async def update_user_sections(uid: str, sections: List[str], admin=Depends(require_admin)):
    p = await get_pool()
    async with p.acquire() as conn:
        await conn.execute("DELETE FROM user_sections WHERE user_id=$1", uid)
        for sid in sections:
            await conn.execute(
                "INSERT INTO user_sections VALUES ($1,$2) ON CONFLICT DO NOTHING", uid, sid)
    return {"ok": True}

@app.delete("/api/users/{uid}")
async def delete_user(uid: str, admin=Depends(require_admin)):
    if uid == 'admin':
        raise HTTPException(400, "Non puoi eliminare admin")
    p = await get_pool()
    async with p.acquire() as conn:
        await conn.execute("DELETE FROM users WHERE id=$1", uid)
        await conn.execute("DELETE FROM user_sections WHERE user_id=$1", uid)
    return {"ok": True}

class LineCreate(BaseModel):
    name: str; description: str = ""

@app.get("/api/lines")
async def list_lines(user=Depends(get_current_user)):
    p = await get_pool()
    async with p.acquire() as conn:
        rows = await conn.fetch("SELECT * FROM revenue_lines")
    return [dict(r) for r in rows]

@app.post("/api/lines")
async def create_line(req: LineCreate, admin=Depends(require_admin)):
    lid = new_id()
    p = await get_pool()
    async with p.acquire() as conn:
        await conn.execute("INSERT INTO revenue_lines VALUES ($1,$2,$3)", lid, req.name, req.description)
    return {"id": lid}

@app.delete("/api/lines/{lid}")
async def delete_line(lid: str, admin=Depends(require_admin)):
    p = await get_pool()
    async with p.acquire() as conn:
        await conn.execute("DELETE FROM revenue_lines WHERE id=$1", lid)
    return {"ok": True}

class SectionCreate(BaseModel):
    name: str; type: str; line_id: str = ""

@app.get("/api/sections")
async def list_sections(user=Depends(get_current_user)):
    p = await get_pool()
    async with p.acquire() as conn:
        rows = await conn.fetch("SELECT * FROM sections")
    return [dict(r) for r in rows]

@app.post("/api/sections")
async def create_section(req: SectionCreate, admin=Depends(require_admin)):
    sid = new_id()
    p = await get_pool()
    async with p.acquire() as conn:
        await conn.execute("INSERT INTO sections VALUES ($1,$2,$3,$4)", sid, req.name, req.type, req.line_id)
    return {"id": sid}

@app.delete("/api/sections/{sid}")
async def delete_section(sid: str, admin=Depends(require_admin)):
    p = await get_pool()
    async with p.acquire() as conn:
        await conn.execute("DELETE FROM sections WHERE id=$1", sid)
        await conn.execute("DELETE FROM criteria WHERE section_id=$1", sid)
        await conn.execute("DELETE FROM user_sections WHERE section_id=$1", sid)
    return {"ok": True}

class CriterionSave(BaseModel):
    method: str; pcts: Dict[str, float] = {}

@app.get("/api/criteria")
async def list_criteria(user=Depends(get_current_user)):
    p = await get_pool()
    async with p.acquire() as conn:
        rows = await conn.fetch("SELECT * FROM criteria")
    return [{"section_id": r['section_id'], "method": r['method'],
             "pcts": json.loads(r['pcts'])} for r in rows]

@app.put("/api/criteria/{sid}")
async def save_criterion(sid: str, req: CriterionSave, admin=Depends(require_admin)):
    p = await get_pool()
    async with p.acquire() as conn:
        await conn.execute("""
            INSERT INTO criteria VALUES ($1,$2,$3)
            ON CONFLICT (section_id) DO UPDATE SET method=$2, pcts=$3
        """, sid, req.method, json.dumps(req.pcts))
    return {"ok": True}

@app.get("/api/entries/{month}")
async def get_entries(month: str, user=Depends(get_current_user)):
    p = await get_pool()
    async with p.acquire() as conn:
        rows = await conn.fetch("SELECT section_id, value FROM entries WHERE month=$1", month)
    return {r['section_id']: r['value'] for r in rows}

class EntrySave(BaseModel):
    values: Dict[str, float]

@app.post("/api/entries/{month}")
async def save_entries(month: str, req: EntrySave, user=Depends(get_current_user)):
    p = await get_pool()
    async with p.acquire() as conn:
        for sid, val in req.values.items():
            await conn.execute("""
                INSERT INTO entries VALUES ($1,$2,$3)
                ON CONFLICT (month, section_id) DO UPDATE SET value=$3
            """, month, sid, val)
    return {"ok": True}

@app.get("/", response_class=HTMLResponse)
async def serve_frontend():
    with open("index.html", "r") as f:
        return f.read()
