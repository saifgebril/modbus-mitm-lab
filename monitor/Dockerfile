FROM python:3.12-slim
# Defender box (Lane D): sniffs ARP (scapy) and polls Modbus registers (pymodbus).
RUN apt-get update && apt-get install -y --no-install-recommends \
        tcpdump iproute2 net-tools \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir scapy==2.5.0 pymodbus==3.6.9
WORKDIR /scripts
CMD ["sleep", "infinity"]
