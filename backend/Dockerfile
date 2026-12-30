FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap arp-scan iproute2 iputils-ping ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py config.py ./
EXPOSE 5051
CMD ["python", "main.py"]