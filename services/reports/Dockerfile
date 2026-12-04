FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    DATABASE_PATH=/data/security_incidents.db

WORKDIR /app
COPY services/reports/requirements.txt /tmp/reports-requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/reports-requirements.txt \
    && groupadd --system service \
    && useradd --system --gid service service \
    && install -d -o service -g service /data

COPY services/ services/
COPY shared/ shared/
COPY database/__init__.py database/init_db.py database/schema.sql database/
COPY scripts/__init__.py scripts/bootstrap_admin.py scripts/

USER service
EXPOSE 5006
CMD ["sh", "-c", "python -m database.init_db && exec python -m services.reports.app"]
