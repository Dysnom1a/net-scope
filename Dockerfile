FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NET_SCOPE_HOST=0.0.0.0 \
    NET_SCOPE_PORT=8787 \
    NET_SCOPE_INTERVAL=60 \
    NET_SCOPE_FILE=/config/scope.yaml

RUN pip install --no-cache-dir pyyaml>=6.0

COPY net_scope /app/net_scope
COPY scope.example.yaml /config/scope.yaml

EXPOSE 8787 8788

CMD ["python", "-m", "net_scope.server"]
