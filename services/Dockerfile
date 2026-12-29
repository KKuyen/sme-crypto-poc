# Một Dockerfile, hai target: "service" cho API, "tools" cho test/ontology/dashboard.
FROM python:3.13.18-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements*.txt /tmp/

FROM base AS service
RUN pip install -q -r /tmp/requirements.txt && useradd -u 10001 app
WORKDIR /app
COPY . /app/
USER app

FROM docker:29.10.2-cli AS dockercli

FROM base AS tools
RUN pip install -q -r /tmp/requirements-tools.txt
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
