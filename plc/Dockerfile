FROM python:3.12-slim
RUN pip install --no-cache-dir pymodbus==3.6.9
WORKDIR /app
COPY server.py .
EXPOSE 502 802
CMD ["python", "server.py"]
