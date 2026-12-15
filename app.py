"""
DevSecOps 실습용 CRUD 백엔드 API - FastAPI (의도적으로 취약하게 작성됨)
!! 교육 목적 전용 - 절대 운영 환경이나 외부에 공개된 서버에 배포하지 마세요 !!
"""
import base64
import hashlib
import json  # [수정] pickle 대신 json 사용 (B301)
import os
import socket
import subprocess
from urllib.parse import urlparse  # [수정] /api/fetch 주소 검사용

import pymysql
import requests
import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

# 백엔드 버전: 이 값 한 곳에서만 정합니다. 버전을 올릴 때는 이 줄만 수정하세요.
API_VERSION = "3.3"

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
INTERNAL_API_KEY = os.environ.get("INTERNAL_API_KEY", "")
ADMIN_JWT = os.environ.get("ADMIN_JWT", "")
DB_HOST = os.getenv("DB_HOST", "db")
DB_USER = os.getenv("DB_USER", "appuser")
DB_PASSWORD = os.getenv("DB_PASSWORD", "apppass123")  # [취약점] 기본 비밀번호 하드코딩
DB_NAME = os.getenv("DB_NAME", "vulnapp")

# [수정] /api/fetch 가 요청할 수 있는 호스트 목록 (쉼표로 구분, 환경변수로 바꿀 수 있음)
FETCH_ALLOWED_HOSTS = {
    h.strip() for h in os.getenv("FETCH_ALLOWED_HOSTS", "example.com").split(",") if h.strip()
}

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


def run_query(query, params=None, fetch="all"):
    """쿼리를 실행하고 결과를 돌려준다. fetch: all | one | none(lastrowid 반환)"""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            # [수정] 값은 params 로 따로 넘겨 드라이버가 이스케이프하게 한다 (B608)
            cur.execute(query, params)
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
    # [예외] 실습용 DB 시드(init.sql)가 MD5 라서 유지한다 (bandit B324, semgrep md5-used-as-password)
    # nosemgrep: python.lang.security.audit.md5-used-as-password.md5-used-as-password, python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5
    pw_hash = hashlib.md5(password.encode()).hexdigest()  # nosec B324

    # [수정] 자리표시자(%s)를 쓰는 파라미터 바인딩 (B608)
    query = "SELECT id, username, role FROM accounts WHERE username = %s AND password = %s"
    # [수정] 비밀번호와 쿼리를 로그에 남기지 않는다
    print(f"[LOGIN] user={username}", flush=True)

    account = run_query(query, (username, pw_hash), fetch="one")
    if not account:
        raise HTTPException(status_code=401, detail="아이디 또는 비밀번호가 올바르지 않습니다.")
    return set_login_cookie(JSONResponse({"username": account["username"]}), account)


@app.post("/api/auth/register", status_code=201)
def register(data: dict = Body(default={})):
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    if not username or not password:
        raise HTTPException(status_code=422, detail="아이디와 비밀번호를 입력하세요.")

    # [취약점] 서버 측 비밀번호 정책 검증 없음
    # [수정] 파라미터 바인딩 (B608)
    if run_query("SELECT id FROM accounts WHERE username = %s", (username,), fetch="one"):
        raise HTTPException(status_code=409, detail="이미 사용 중인 아이디입니다.")

    # [예외] 실습용 DB 시드(init.sql)가 MD5 라서 유지한다 (bandit B324, semgrep md5-used-as-password)
    # nosemgrep: python.lang.security.audit.md5-used-as-password.md5-used-as-password, python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5
    pw_hash = hashlib.md5(password.encode()).hexdigest()  # nosec B324
    account_id = run_query(
        "INSERT INTO accounts (username, password) VALUES (%s, %s)",
        (username, pw_hash),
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
    # [수정] 검색어는 LIKE 패턴 값으로만 전달 (B608)
    query = "SELECT id, name, gender, age FROM people WHERE name LIKE %s ORDER BY id DESC"
    rows = run_query(query, (f"%{q.strip()}%",))
    return {"items": rows, "total": len(rows)}


# Create
@app.post("/api/members", status_code=201)
def create_member(data: dict = Body(default={}), account: dict = Depends(current_account)):
    name, gender, age = read_person_payload(data)
    # [수정] 파라미터 바인딩 (B608)
    person_id = run_query(
        "INSERT INTO people (name, gender, age) VALUES (%s, %s, %s)",
        (name, gender, age),
        fetch="none",
    )
    return run_query(
        "SELECT id, name, gender, age FROM people WHERE id = %s", (person_id,), fetch="one"
    )


# Update
# [수정] person_id 를 int 로 받아 숫자가 아니면 FastAPI 가 422 로 거절한다
@app.put("/api/members/{person_id}")
def update_member(
    person_id: int,
    data: dict = Body(default={}),
    account: dict = Depends(current_account),
):
    name, gender, age = read_person_payload(data)
    # [수정] 파라미터 바인딩 (B608)
    if not run_query("SELECT id FROM people WHERE id = %s", (person_id,), fetch="one"):
        raise HTTPException(status_code=404, detail="사용자를 찾을 수 없습니다.")
    run_query(
        "UPDATE people SET name = %s, gender = %s, age = %s WHERE id = %s",
        (name, gender, age, person_id),
        fetch="none",
    )
    return run_query(
        "SELECT id, name, gender, age FROM people WHERE id = %s", (person_id,), fetch="one"
    )


# Delete
@app.delete("/api/members/{person_id}", status_code=204)
def delete_member(person_id: int, account: dict = Depends(current_account)):
    # [취약점] 역할(role) 확인 없이 누구나 삭제 가능
    # [수정] person_id 를 int 로 받고 파라미터 바인딩 (B608)
    if not run_query("SELECT id FROM people WHERE id = %s", (person_id,), fetch="one"):
        raise HTTPException(status_code=404, detail="사용자를 찾을 수 없습니다.")
    run_query("DELETE FROM people WHERE id = %s", (person_id,), fetch="none")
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
    # [수정] 셸을 거치지 않고 인자 리스트로 실행 (B602)
    output = subprocess.run(
        ["getent", "hosts", host],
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
    # [수정] SSRF 방지: http/https 이고 허용 목록(FETCH_ALLOWED_HOSTS)에 있는 호스트만 요청한다
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in FETCH_ALLOWED_HOSTS:
        raise HTTPException(status_code=400, detail="허용되지 않은 주소입니다.")
    # [수정] TLS 인증서 검증을 끄지 않는다 (B501), 리다이렉트로 다른 호스트에 가지 않게 한다
    # [예외] semgrep 은 위의 허용 목록 검사를 인식하지 못해 계속 잡으므로 사유를 남기고 제외한다
    # nosemgrep: python.flask.security.injection.ssrf-requests.ssrf-requests
    r =requests.get(url, timeout=5, allow_redirects=False)
    return {"status": r.status_code, "body": r.text[:2000]}


@app.post("/api/profile/import")
async def import_profile(request: Request):
    # [수정] pickle 대신 JSON 으로만 받는다 (B301)
    obj = json.loads(await request.body())
    return {"imported": str(obj)}


@app.get("/api/debug")
def debug_info():
    # [취약점] 환경변수 등 내부 정보 노출
    return {"env": dict(os.environ), "secret_key": SECRET_KEY}


if __name__ == "__main__":
    # [수정] 자동 리로드(개발용) 제거
    # [예외] 컨테이너 안에서는 0.0.0.0 바인딩이 필요하다
    uvicorn.run("app:app", host="0.0.0.0", port=5000)  # nosec B104
