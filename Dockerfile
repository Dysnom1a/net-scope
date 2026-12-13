FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NET_SCOPE_HOST=0.0.0.0 \
    NET_SCOPE_PORT=8787 \
    NET_SCOPE_INTERVAL=60 \
    NET_SCOPE_FILE=/config/scope.yaml

RUN pip install --no-cache-dir pyyaml==6.0.4

COPY net_scope /app/net_scope
COPY scope.example.yaml /config/scope.yaml

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)" || exit 1

CMD ["python", "-m", "net_scope.server"]
