# PathScope container image.
#
#   docker build -t pathscope .
#   cat requests.txt | docker run --rm -i pathscope --stream --format text
#   docker run --rm -v "$PWD:/data:ro" pathscope -i /data/requests.txt --format json
#
# The image contains nothing but PathScope and a Python runtime: no scanners,
# no networking tools, no third-party packages.

FROM python:3.12-slim AS base

LABEL org.opencontainers.image.title="PathScope" \
      org.opencontainers.image.description="Passive, offline triage of path-like request parameters" \
      org.opencontainers.image.source="https://github.com/mrdineshpathro/pathscope" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0

# Unprivileged user: nothing in PathScope needs root.
RUN groupadd --system --gid 10001 pathscope \
 && useradd --system --uid 10001 --gid pathscope --create-home pathscope

WORKDIR /opt/pathscope
COPY path_detector.py ./
COPY pathscope ./pathscope
COPY assets ./assets
COPY README.md LICENSE ./

# Byte-compile once so runs stay fast; drop the source copies for a smaller layer.
RUN python3 -m compileall -q pathscope path_detector.py \
 && chmod -R a+rX /opt/pathscope

USER pathscope
WORKDIR /home/pathscope

# Inputs are mounted read-only; the default run documents itself.
VOLUME ["/data"]
ENTRYPOINT ["python3", "/opt/pathscope/path_detector.py"]
CMD ["--help"]

# Sanity check used by CI and `docker run --rm pathscope --self-test`.
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=1 \
  CMD ["python3", "/opt/pathscope/path_detector.py", "--no-banner", "--self-test"]
