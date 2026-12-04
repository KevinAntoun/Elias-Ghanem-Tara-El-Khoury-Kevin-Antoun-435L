
FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV HOST=0.0.0.0
ENV ASSETS_PORT=5002

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY shared/ ./shared/
COPY services/assets/ ./services/assets/

EXPOSE 5002

CMD ["python", "-m", "services.assets.app"]
