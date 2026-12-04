
FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV HOST=0.0.0.0
ENV USERS_PORT=5001

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY shared/ ./shared/
COPY services/users/ ./services/users/

EXPOSE 5001

CMD ["python", "-m", "services.users.app"]
