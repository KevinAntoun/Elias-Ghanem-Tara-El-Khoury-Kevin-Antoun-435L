
FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV HOST=0.0.0.0
ENV INCIDENTS_PORT=5003

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY shared/ ./shared/
COPY services/incidents/ ./services/incidents/

EXPOSE 5003

CMD ["python", "-m", "services.incidents.app"]
