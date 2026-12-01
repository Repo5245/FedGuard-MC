# FedGuard-MC runtime image (CPU). One image serves every role: server, client, detector, dashboard.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY fedguard/ fedguard/
COPY scripts/ scripts/
COPY deploy/*.py deploy/
COPY dashboard/ dashboard/
COPY configs/ configs/

# run as an unprivileged user
RUN useradd --create-home --uid 1000 fedguard && mkdir -p /app/models /app/alerts /app/results \
    && chown -R fedguard /app
USER fedguard

EXPOSE 8080 8501
CMD ["python", "scripts/live_detect.py", "--help"]
