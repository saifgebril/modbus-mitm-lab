FROM python:3.12-slim
# Runtime tools for the MitM lane: packet capture, routing/forwarding control,
# iptables (to send forwarded packets into NFQUEUE), and the netfilter-queue libs.
# gcc + the -dev headers are needed to build the NetfilterQueue Python extension.
RUN apt-get update && apt-get install -y --no-install-recommends \
        tcpdump iproute2 iputils-ping net-tools \
        iptables \
        build-essential libnetfilter-queue-dev libnfnetlink-dev \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir scapy==2.5.0 pymodbus==3.6.9 netfilterqueue==1.1.0
WORKDIR /scripts
CMD ["sleep", "infinity"]
