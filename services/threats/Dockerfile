FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    DATABASE_PATH=/data/security_incidents.db

WORKDIR /app
COPY services/threats/requirements.txt /tmp/threats-requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/threats-requirements.txt \
    && groupadd --system service \
    && useradd --system --gid service service \
    && install -d -o service -g service /data

COPY services/__init__.py services/__init__.py
COPY services/threats/__init__.py services/threats/app.py services/threats/routes.py services/threats/
COPY services/users/ services/users/
COPY shared/ shared/
COPY database/__init__.py database/init_db.py database/schema.sql database/
COPY scripts/__init__.py scripts/bootstrap_admin.py scripts/

USER service
EXPOSE 5004
CMD ["sh", "-c", "python -m database.init_db && exec python -m services.threats.app"]
