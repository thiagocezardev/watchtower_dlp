# Servidor AI-DLP. Build a partir da raiz do repositório:
#   docker build -f server/Dockerfile -t ai-dlp-server .
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AIDLP_DATA_DIR=/data
RUN useradd --create-home --uid 10001 aidlp && mkdir -p /data /tls && chown aidlp /data
WORKDIR /app
COPY server/requirements.txt server/requirements.txt
RUN pip install --no-cache-dir -r server/requirements.txt
COPY server/ server/
COPY deployment/gpo/ deployment/gpo/
USER aidlp
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import ssl,urllib.request;urllib.request.urlopen('https://127.0.0.1:8443/api/v1/health',context=ssl._create_unverified_context())" || exit 1
CMD ["uvicorn", "--factory", "server.main:get_app", "--host", "0.0.0.0", "--port", "8443", \
     "--ssl-keyfile", "/tls/tls.key", "--ssl-certfile", "/tls/tls.crt", "--proxy-headers"]
