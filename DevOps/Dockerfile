FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY DevOps/requirements.txt .
RUN pip install -r requirements.txt
COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY tools/ ./tools/
COPY DevOps/entrypoint.sh /entrypoint.sh
# run as an unprivileged user, never as root
RUN useradd --create-home --uid 10001 app && mkdir -p /app/instance /app/data \
    && chown -R app /app && sed -i "s/\r$//" /entrypoint.sh && chmod +x /entrypoint.sh
USER app
ENV DATA_DIR=/app/data INSTANCE_DIR=/app/instance
EXPOSE 5000
ENTRYPOINT ["/entrypoint.sh"]
