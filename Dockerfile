# Runs the incremental feed processor as an unprivileged user. No credentials are baked in.
FROM python:3.12-slim
RUN useradd --system --uid 10001 --home-dir /var/lib/cbd --create-home cbd
WORKDIR /opt/cbd
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && rm -rf /root/.cache
USER cbd
VOLUME ["/var/lib/cbd", "/data/cloudtrail", "/var/log/cloude-breach"]
ENTRYPOINT ["breach-stream", "--input-dir", "/data/cloudtrail", "--feed", "/var/log/cloude-breach/feed.jsonl", \
            "--database", "/var/lib/cbd/stream.sqlite3", "--health", "/var/lib/cbd/health.json"]
CMD ["--interval", "60"]
