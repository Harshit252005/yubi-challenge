FROM python:3.12.16-slim
WORKDIR /app
COPY pyproject.toml .
RUN pip install --no-cache-dir --upgrade pip==24.3.1 && pip install --no-cache-dir .
COPY src/ ./src/
COPY tests/ ./tests/
COPY README.md SUBMISSION.md ./
ENV PYTHONPATH=/app/src
CMD ["python", "-m", "voice_audit.runner"]