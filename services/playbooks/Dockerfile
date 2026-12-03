# Security Playbook and Response Automation service (Service 9) - Elias Ghanem
# Build from the repository root:
#   docker build -f services/playbooks/Dockerfile -t security-incidents/playbooks:2.0.0 .
# Secrets (JWT_SECRET, AUDIT/NOTIFICATION/REFERENCE tokens) are passed at run
# time with --env-file or Compose; none are copied into the image.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PLAYBOOKS_PORT=5009 \
    DATABASE_PATH=/data/security_incidents.db

WORKDIR /app

COPY services/playbooks/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY shared/ shared/
COPY database/__init__.py database/init_db.py database/schema.sql database/
COPY services/__init__.py services/
COPY services/playbooks/__init__.py services/playbooks/app.py services/playbooks/routes.py services/playbooks/health.py services/playbooks/

# /health is the container liveness check; GET /ready also checks the
# database and the Users service (readiness).
# Run as an unprivileged user; /data holds the SQLite file on a volume.
RUN useradd --uid 1000 --create-home appuser && mkdir /data && chown appuser /data
USER appuser
VOLUME /data

EXPOSE 5009
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5009/health', timeout=2)"

CMD ["sh", "-c", "python -m database.init_db && python -m services.playbooks.app"]
