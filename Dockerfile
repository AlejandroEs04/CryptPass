# Cryptpass server image (Ubuntu/any Linux host with Docker).
# The GUI client is Windows-only and intentionally not included here.

FROM python:3.12-slim

WORKDIR /app

COPY requirements-server.txt .
RUN pip install --no-cache-dir -r requirements-server.txt

COPY shared/ ./shared/
COPY server/ ./server/

RUN useradd --create-home --uid 1000 cryptpass \
    && mkdir -p /app/storage \
    && chown -R cryptpass:cryptpass /app
USER cryptpass

EXPOSE 5050

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python -c "\
import json, socket, sys; \
cfg = json.load(open('server/config.json')); \
s = socket.create_connection(('127.0.0.1', cfg.get('port', 5050)), timeout=2); \
s.close()" || exit 1

ENTRYPOINT ["python", "server/server.py"]
CMD ["--config", "server/config.json"]
