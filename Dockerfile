# The OSINT Vault — web interface in a container.
#   docker build -t osint-vault .
#   docker run -d -p 8080:8080 -e OSINT_VAULT_PASSWORD=valami-eros osint-vault
FROM python:3.13-slim

WORKDIR /app
COPY dork.py .

ENV HOST=0.0.0.0 \
    PORT=8080 \
    NO_COLOR=1 \
    PYTHONUNBUFFERED=1

EXPOSE 8080
USER nobody

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT', '8080'), timeout=4)"

CMD ["python", "dork.py", "--serve"]
