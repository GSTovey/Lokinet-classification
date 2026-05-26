FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV LOKY_MAX_CPU_COUNT=1

WORKDIR /app

COPY docker-requirements.txt .
RUN pip install --no-cache-dir -r docker-requirements.txt

COPY code ./code
COPY data/features ./data/features

RUN mkdir -p /app/code/output/temp

WORKDIR /app/code

CMD ["python", "run.py"]
