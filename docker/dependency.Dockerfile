# Generic image for services that Elias Ghanem's services depend on (Users,
# Assets, Audit) so they can run in the same Compose deployment.
# Build from the repository root with --build-arg SERVICE=<name> PORT=<port>.

FROM python:3.12-slim

ARG SERVICE
ARG PORT
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    DATABASE_PATH=/data/security_incidents.db \
    SERVICE=${SERVICE} \
    PORT=${PORT}

WORKDIR /app

RUN pip install --no-cache-dir Flask requests python-dotenv PyJWT

COPY shared/ shared/
COPY database/__init__.py database/init_db.py database/schema.sql database/
COPY scripts/ scripts/
COPY services/__init__.py services/
COPY services/${SERVICE}/ services/${SERVICE}/

RUN useradd --uid 1000 --create-home appuser && mkdir /data && chown appuser /data
USER appuser
VOLUME /data

EXPOSE ${PORT}
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/health', timeout=2)"

CMD ["sh", "-c", "python -m database.init_db && python -m services.${SERVICE}.app"]
