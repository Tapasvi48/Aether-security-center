# Hello module: the example Aether Security Center module (Python standard library only).
# Build (from the repository root):  docker build -t aether-hello:1 examples/hello-module
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HELLO_PORT=8790 \
    HELLO_BASE_PATH=/hello

WORKDIR /app
RUN useradd --system --uid 10001 --no-create-home --home-dir /app --shell /usr/sbin/nologin hello
COPY --chown=root:root --chmod=0644 hello.py hello_ticket.py ./

USER hello
EXPOSE 8790
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["python", "/app/hello.py", "--check"]
CMD ["python", "/app/hello.py"]
