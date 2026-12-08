FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends e2fsprogs util-linux \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY helper.py /app/helper.py
COPY assets /app/assets
ENTRYPOINT ["python", "/app/helper.py"]
