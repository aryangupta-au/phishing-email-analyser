FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY sample-data ./sample-data
RUN pip install --no-cache-dir . && mkdir -p /data

ENV PYTHONUNBUFFERED=1
EXPOSE 8765
# API server; cases persist in the /data volume.
CMD ["phishing-analyser", "--db", "/data/phishing-cases.db", "serve", "--host", "0.0.0.0", "--port", "8765"]
