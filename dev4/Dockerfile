FROM golang:1.27.4-bookworm

ENV CGO_ENABLED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GOBIN=/usr/local/bin

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-venv \
    git \
    ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN go install github.com/lc/gau/v2/cmd/gau@v2.2.4 \
 && go install github.com/tomnomnom/waybackurls@v0.1.0 \
 && go install github.com/projectdiscovery/katana/cmd/katana@v1.8.0

RUN python3 -m venv /opt/dev4-venv
ENV PATH="/opt/dev4-venv/bin:${PATH}"

RUN git clone --depth 1 https://github.com/GerbenJavado/LinkFinder.git /opt/LinkFinder \
 && git clone --depth 1 https://github.com/m4ll0k/SecretFinder.git /opt/SecretFinder \
 && python -m pip install --no-cache-dir --upgrade pip \
 && python -m pip install --no-cache-dir \
      -r /opt/LinkFinder/requirements.txt \
      -r /opt/SecretFinder/requirements.txt \
      requests requests-file jsbeautifier lxml six rjsmin termcolor

ENV LINKFINDER_PATH=/opt/LinkFinder/linkfinder.py \
    SECRETFINDER_PATH=/opt/SecretFinder/SecretFinder.py

RUN groupadd --system dev4 \
 && useradd --system --gid dev4 --create-home dev4

WORKDIR /app
COPY dev4.py parsers.py scope.py ./
RUN chown -R dev4:dev4 /app /home/dev4

USER dev4
ENV HOME=/home/dev4

ENTRYPOINT ["/opt/dev4-venv/bin/python", "/app/dev4.py"]
