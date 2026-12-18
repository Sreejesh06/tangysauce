FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt langchain>=0.3.0
CMD ["python", "-m", "uvicorn", "app:app"]
