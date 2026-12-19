FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt pyproject.toml README.md LICENSE ./
COPY agentpwn ./agentpwn
COPY demo_lab ./demo_lab

RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir .

ENTRYPOINT ["agentpwn"]
CMD ["--demo"]
