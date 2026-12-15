# [취약점] 지원 종료된 오래된 베이스 이미지 (이미지 스캔 실습용)
FROM python:3.9-slim-buster

WORKDIR /app

# [취약점] 이미지에 시크릿 하드코딩
ENV DB_PASSWORD=apppass123
ENV SECRET_KEY=super-secret-key-12345

COPY requirements.txt .
RUN pip install -r requirements.txt

# [취약점] 불필요한 파일까지 전부 복사 (.dockerignore 없음)
COPY . .

EXPOSE 5000

# [취약점] USER 지정 없음 -> root 로 실행, HEALTHCHECK 없음
CMD ["python", "app.py"]
