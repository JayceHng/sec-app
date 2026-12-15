"""
DevSecOps 실습용 CRUD 백엔드 API - FastAPI (의도적으로 취약하게 작성됨)
!! 교육 목적 전용 - 절대 운영 환경이나 외부에 공개된 서버에 배포하지 마세요 !!
"""
import base64
import hashlib
import os
import pickle
import socket
import subprocess

import pymysql
import requests
import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

# 백엔드 버전: 이 값 한 곳에서만 정합니다. 버전을 올릴 때는 이 줄만 수정하세요.
API_VERSION = "1.1"

# [취약점] API 문서(Swagger UI)를 인증 없이 외부에 노출
app = FastAPI(
    title="DevSecOps CRUD Backend API",
    version=API_VERSION,
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
)

# [취약점] 소스코드에 하드코딩된 시크릿
SECRET_KEY = "super-secret-key-12345"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
# [취약점] 하드코딩된 내부 API 키와 관리자용 JWT (실습용 가짜 값 - 실제로 쓰이는 키가 아님)
INTERNAL_API_KEY = "9f2c7a1e4b8d3f6a0c5e7b9d2a4f6c8e1b3d5f7a"
ADMIN_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTcwMDAwMDAwMH0.k3Jx9QmW2nVb7Lp0sT4yHc8RzE1uGdA6fXoKiNwMjYq"

DB_HOST = os.getenv("DB_HOST", "db")
DB_USER = os.getenv("DB_USER", "appuser")
DB_PASSWORD = os.getenv("DB_PASSWORD", "apppass123")  # [취약점] 기본 비밀번호 하드코딩
DB_NAME = os.getenv("DB_NAME", "vulnapp")

COOKIE_NAME = "access_token"
FILES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


def get_db():
    return pymysql.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )


def run_query(query, fetch="all"):
    """쿼리를 실행하고 결과를 돌려준다. fetch: all | one | none(lastrowid 반환)"""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(query)
            if fetch == "all":
                return cur.fetchall()
            if fetch == "one":
                return cur.fetchone()
            return cur.lastrowid
    finally:
        conn.close()


@app.exception_handler(Exception)
def handle_exception(request: Request, exc: Exception):
    # [취약점] 내부 오류 메시지(SQL 오류 등)를 그대로 응답에 노출
    return JSONResponse(status_code=500, content={"detail": f"{type(exc).__name__}: {exc}"})


@app.middleware("http")
async def add_headers(request: Request, call_next):
    response = await call_next(request)
    # [취약점] 모든 출처를 허용하는 CORS 설정
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "*"
    response.headers["X-API-Version"] = API_VERSION
    return response


# ---------------------------------------------------------------------------
# 인증
# ---------------------------------------------------------------------------
def make_token(account):
    # [취약점] 서명 없는 예측 가능한 토큰 (base64 로 인코딩만 함 -> 위조 가능)
    raw = f"{account['id']}:{account['username']}:{account['role']}"
    return base64.b64encode(raw.encode()).decode()


def current_account(request: Request):
    token = request.cookies.get(COOKIE_NAME, "")
    try:
        account_id, username, role = base64.b64decode(token).decode().split(":", 2)
    except Exception:
        raise HTTPException(status_code=401, detail="로그인이 필요합니다.")
    # [취약점] 토큰 내용을 DB와 대조하지 않고 그대로 신뢰
    return {"id": account_id, "username": username, "role": role}


def set_login_cookie(response, account):
    # [취약점] HttpOnly / Secure 속성 없는 인증 쿠키
    response.set_cookie(COOKIE_NAME, make_token(account), path="/")
    return response


# [취약점] Pydantic 모델 대신 dict 로 받아 입력값 검증을 하지 않음
@app.post("/api/auth/login")
def login(data: dict = Body(default={})):
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))

    # [취약점] 취약한 해시 알고리즘(MD5)
    pw_hash = hashlib.md5(password.encode()).hexdigest()

    # [취약점] SQL Injection - 문자열 결합으로 쿼리 생성
    query = (
        "SELECT id, username, role FROM accounts "
        f"WHERE username = '{username}' AND password = '{pw_hash}'"
    )
    # [취약점] 민감 정보(비밀번호) 로그 출력
    print(f"[LOGIN] user={username} password={password} query={query}", flush=True)

    account = run_query(query, fetch="one")
    if not account:
        raise HTTPException(status_code=401, detail="아이디 또는 비밀번호가 올바르지 않습니다.")
    return set_login_cookie(JSONResponse({"username": account["username"]}), account)


@app.post("/api/auth/register", status_code=201)
def register(data: dict = Body(default={})):
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    if not username or not password:
        raise HTTPException(status_code=422, detail="아이디와 비밀번호를 입력하세요.")

    # [취약점] 서버 측 비밀번호 정책 검증 없음, SQL Injection
    if run_query(f"SELECT id FROM accounts WHERE username = '{username}'", fetch="one"):
        raise HTTPException(status_code=409, detail="이미 사용 중인 아이디입니다.")

    pw_hash = hashlib.md5(password.encode()).hexdigest()
    account_id = run_query(
        f"INSERT INTO accounts (username, password) VALUES ('{username}', '{pw_hash}')",
        fetch="none",
    )
    account = {"id": account_id, "username": username, "role": "user"}
    response = JSONResponse({"id": account_id, "username": username}, status_code=201)
    return set_login_cookie(response, account)


@app.post("/api/auth/logout", status_code=204)
def logout():
    response = Response(status_code=204)
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


@app.get("/api/auth/me")
def me(account: dict = Depends(current_account)):
    return account


# ---------------------------------------------------------------------------
# 사용자 관리 CRUD
# ---------------------------------------------------------------------------
PERSON_COLUMNS = "id, name, gender, age"


def read_person_payload(data):
    name = str(data.get("name", "")).strip()
    gender = str(data.get("gender", ""))
    try:
        age = int(data.get("age"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="입력값을 확인하세요.")
    if not name:
        raise HTTPException(status_code=422, detail="입력값을 확인하세요.")
    # [취약점] name / gender 값에 대한 검증·이스케이프 없음 (SQLi, Stored XSS)
    return name, gender, age


# Read
@app.get("/api/members")
def list_members(q: str = "", account: dict = Depends(current_account)):
    # [취약점] SQL Injection
    query = (
        f"SELECT {PERSON_COLUMNS} FROM people "
        f"WHERE name LIKE '%{q.strip()}%' ORDER BY id DESC"
    )
    rows = run_query(query)
    return {"items": rows, "total": len(rows)}


# Create
@app.post("/api/members", status_code=201)
def create_member(data: dict = Body(default={}), account: dict = Depends(current_account)):
    name, gender, age = read_person_payload(data)
    # [취약점] SQL Injection
    person_id = run_query(
        f"INSERT INTO people (name, gender, age) VALUES ('{name}', '{gender}', {age})",
        fetch="none",
    )
    return run_query(
        f"SELECT {PERSON_COLUMNS} FROM people WHERE id = {person_id}", fetch="one"
    )


# Update
# [취약점] person_id 를 int 가 아닌 str 로 받아 검증 없이 쿼리에 사용 (SQL Injection)
@app.put("/api/members/{person_id}")
def update_member(
    person_id: str,
    data: dict = Body(default={}),
    account: dict = Depends(current_account),
):
    name, gender, age = read_person_payload(data)
    if not run_query(f"SELECT id FROM people WHERE id = {person_id}", fetch="one"):
        raise HTTPException(status_code=404, detail="사용자를 찾을 수 없습니다.")
    run_query(
        f"UPDATE people SET name = '{name}', gender = '{gender}', age = {age} "
        f"WHERE id = {person_id}",
        fetch="none",
    )
    return run_query(
        f"SELECT {PERSON_COLUMNS} FROM people WHERE id = {person_id}", fetch="one"
    )


# Delete
@app.delete("/api/members/{person_id}", status_code=204)
def delete_member(person_id: str, account: dict = Depends(current_account)):
    # [취약점] SQL Injection, 역할(role) 확인 없이 누구나 삭제 가능
    if not run_query(f"SELECT id FROM people WHERE id = {person_id}", fetch="one"):
        raise HTTPException(status_code=404, detail="사용자를 찾을 수 없습니다.")
    run_query(f"DELETE FROM people WHERE id = {person_id}", fetch="none")
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# 버전 / 상태
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    return f"""<!DOCTYPE html>
<html lang="ko">
<head><meta charset="utf-8"><title>Backend API</title></head>
<body style="font-family:sans-serif;text-align:center;margin-top:80px">
  <h1>DevSecOps CRUD Backend API</h1>
  <h2 id="api-version">api-version {API_VERSION}</h2>
  <p>status: running · <a href="/api/docs">API 문서</a></p>
</body>
</html>"""


@app.get("/api/version")
def version():
    return {"service": "backend", "framework": "fastapi", "api-version": API_VERSION}


@app.get("/api/health")
def health():
    try:
        run_query("SELECT 1", fetch="one")
        database, code, http_status = "ok", 200, "200 OK"
    except Exception:
        database, code, http_status = "error", 503, "503 Service Unavailable"
    body = {
        "status": "ok" if code == 200 else "unavailable",
        "http_status": http_status,
        "app": "ok",
        "database": database,
        "version": API_VERSION,
        "api-version": API_VERSION,
    }
    return JSONResponse(body, status_code=code)


@app.get("/api/system/meta")
def system_meta(request: Request, account: dict = Depends(current_account)):
    try:
        server_ip = socket.gethostbyname(socket.gethostname())
    except OSError:
        server_ip = "-"
    client_ip = request.client.host if request.client else "-"
    return {
        "server_name": socket.gethostname(),
        "server_ip": os.getenv("SERVER_IP") or server_ip,
        "version": API_VERSION,
        "ip": request.headers.get("x-real-ip", client_ip),
        "xff": request.headers.get("x-forwarded-for", "-"),
    }


# ---------------------------------------------------------------------------
# 관리/진단용 엔드포인트 (화면에는 없지만 열려 있는 취약한 API)
# ---------------------------------------------------------------------------
@app.get("/api/accounts")
def list_accounts():
    # [취약점] 인증 없이 전체 계정 정보(비밀번호 해시 포함) 노출
    rows = run_query("SELECT * FROM accounts")
    for r in rows:
        r["created_at"] = str(r["created_at"])
    return rows


@app.get("/api/lookup")
def lookup(host: str = "localhost"):
    # [취약점] OS Command Injection - 사용자 입력을 셸 명령에 그대로 사용
    output = subprocess.run(
        "getent hosts " + host,
        shell=True,
        capture_output=True,
        text=True,
    )
    return {"host": host, "output": output.stdout + output.stderr}


@app.get("/api/file")
def read_file(name: str = "notice.txt"):
    # [취약점] Path Traversal - 경로 검증 없음 (예: ../app.py)
    path = os.path.join(FILES_DIR, name)
    with open(path, "r", encoding="utf-8") as f:
        return {"name": name, "content": f.read()}


@app.get("/api/fetch")
def fetch_url(url: str = ""):
    # [취약점] SSRF + TLS 인증서 검증 비활성화
    r = requests.get(url, timeout=5, verify=False)
    return {"status": r.status_code, "body": r.text[:2000]}


@app.post("/api/profile/import")
async def import_profile(request: Request):
    # [취약점] 안전하지 않은 역직렬화(pickle)
    obj = pickle.loads(base64.b64decode(await request.body()))
    return {"imported": str(obj)}


@app.get("/api/debug")
def debug_info():
    # [취약점] 환경변수 등 내부 정보 노출
    return {"env": dict(os.environ), "secret_key": SECRET_KEY}


if __name__ == "__main__":
    # [취약점] 모든 인터페이스 바인딩 + 자동 리로드(개발용 설정)를 운영 이미지에서 사용
    uvicorn.run("app:app", host="0.0.0.0", port=5000, reload=True)
