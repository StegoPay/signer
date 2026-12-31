# The StegoPay signer. Holds your keys; needs outbound HTTPS to the StegoPay API only.
# Base image pinned by digest (the multi-arch index of python:3.11-slim on 2026-12-31), so a moved tag can't change
# what we build on. To bump: docker buildx imagetools inspect python:3.11-slim  (the top "Digest:" line)
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
RUN useradd --uid 10001 --create-home signer
WORKDIR /app
COPY requirements.txt .
# hash-locked: pip refuses any file whose hash isn't in requirements.txt
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY stego_core/ stego_core/
COPY signer/ signer/
ENV CDP_DATA_DIR=/data PYTHONUNBUFFERED=1
VOLUME /data
USER signer
ENTRYPOINT ["python", "-m", "signer.cli"]
CMD ["run"]
