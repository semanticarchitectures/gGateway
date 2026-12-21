FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY *.py ./

RUN python3 -m unittest discover -v

EXPOSE 8095 9100
CMD ["python3", "app.py"]
