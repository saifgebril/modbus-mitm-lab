MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W)/certs:/certs" -w /certs python:3.12-slim sh -c "pip install -q cryptography && python gen_certs.py"
