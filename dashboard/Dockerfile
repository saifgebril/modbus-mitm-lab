FROM python:3.12-slim
# Dashboard backend: Flask API + SSE, controls the lab via the Docker socket,
# polls the PLC and runs the tank engine (Lane C's tank_sim.py, headless).
RUN pip install --no-cache-dir \
        flask==3.0.3 \
        pymodbus==3.6.9 \
        matplotlib==3.9.2 \
        docker==7.1.0
WORKDIR /app
# Code is bind-mounted from ./dashboard in compose so it can be edited without a
# rebuild; this COPY is only a fallback if the image is run without the mount.
COPY . /app
CMD ["python", "-u", "app.py"]
