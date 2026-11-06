FROM python:3.11-slim

LABEL maintainer="allyxzs"
LABEL description="VeritasTria v3.5 - Autonomous Dual-Brain Verification & Security Agent"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app"

WORKDIR /app

COPY pyproject.toml requirements.txt README.md ./
COPY veritasduo/ ./veritasduo/
COPY prompts/ ./prompts/
COPY examples/ ./examples/
COPY tests/ ./tests/

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -e .

USER nobody

ENTRYPOINT ["veritas"]
CMD ["--help"]
