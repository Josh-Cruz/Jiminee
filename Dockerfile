FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY policy ./policy
COPY demo ./demo
COPY evals ./evals
COPY config ./config

RUN uv sync --frozen --no-dev

ENV PYTHONPATH=/app
ENV JIMINEE_PUBLIC_DEMO=1
EXPOSE 8787

CMD ["uv", "run", "--no-sync", "jiminee", "ui", "--host", "0.0.0.0", "--port", "8787"]
