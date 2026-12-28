# The StegoPay signer. Holds your keys; needs outbound HTTPS to the StegoPay API only.
FROM python:3.11-slim
RUN useradd --uid 10001 --create-home signer
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY stego_core/ stego_core/
COPY signer/ signer/
ENV CDP_DATA_DIR=/data PYTHONUNBUFFERED=1
VOLUME /data
USER signer
ENTRYPOINT ["python", "-m", "signer.cli"]
CMD ["run"]
