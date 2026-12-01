#!/bin/sh
# Starts gunicorn; serves HTTPS when instance/certs/cert.pem exists.
# One worker on purpose: the experiment state lives in memory.
set -e
cd /app/backend
CERT=/app/instance/certs/cert.pem
KEY=/app/instance/certs/key.pem
if [ -f "$CERT" ] && [ -f "$KEY" ] && [ "${TLS:-auto}" != "0" ]; then
  echo "Serving HTTPS on port 5000"
  exec gunicorn -b 0.0.0.0:5000 --timeout 180 --workers 1 --threads 4 \
       --certfile "$CERT" --keyfile "$KEY" app:app
fi
echo "Serving HTTP on port 5000 (no certificate in instance/certs)"
exec gunicorn -b 0.0.0.0:5000 --timeout 180 --workers 1 --threads 4 app:app
