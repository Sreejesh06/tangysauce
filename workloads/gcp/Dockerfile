# Shared Cloud Run image for GCP AI-SPM workloads (`run-gemini-support-agent`, `run-shadow-groq-bot`).
# Includes google-genai, openai, and langchain for Artifact Registry AI-package discovery.
FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8080

CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8080}"]
