FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends snmp && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY migration.py network_map.py billing.py manage_users.py security.py scheduler.py app.py bdcom_onu.py snmp.py cli.py mikrotik.py check.py ipcheck.py ./
RUN chmod 0644 /app/*.py
# config.json, onu.db та report.txt лежать у /data
WORKDIR /data
ENV PYTHONUNBUFFERED=1
USER 10001:10001
CMD ["python", "/app/app.py"]
