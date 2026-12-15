# [취약점] 지원 종료된 오래된 OS(Debian buster) 베이스 이미지 (이미지 스캔 실습용)
# [수정] Python 3.9 -> 3.11 (취약점이 고쳐진 라이브러리 버전이 3.11 이상을 요구)
FROM python:3.11-slim-buster

WORKDIR /app

# [수정] 이미지에 시크릿을 넣지 않는다 (hadolint DL3064)
#        ENV DB_PASSWORD, ENV SECRET_KEY 두 줄을 삭제했습니다.
#        DB_PASSWORD 는 실행할 때 주입합니다 (k8s 는 Secret, compose 는 environment).

COPY requirements.txt .
# [수정] pip 캐시를 이미지에 남기지 않는다 (hadolint DL3042)
RUN pip install --no-cache-dir -r requirements.txt

# [취약점] 불필요한 파일까지 전부 복사 (.dockerignore 없음)
COPY . .

EXPOSE 5000

# [수정] 일반 사용자(appuser)를 만들어 root 가 아닌 계정으로 실행 (semgrep missing-user)
# [수정] 이름 대신 숫자 UID 로 지정 (hadolint DL3066)
RUN useradd --system --no-create-home --no-log-init --uid 10001 appuser
USER 10001

# [취약점] HEALTHCHECK 없음
CMD ["python", "app.py"]

