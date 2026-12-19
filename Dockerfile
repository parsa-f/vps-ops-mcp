FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py mcp_guard.py oauth.py ./

RUN mkdir -p /app/jobs /app/data && \
    useradd --create-home --shell /bin/bash opsuser && \
    chown -R opsuser:opsuser /app

USER opsuser

EXPOSE 8090

CMD ["python", "server.py"]
