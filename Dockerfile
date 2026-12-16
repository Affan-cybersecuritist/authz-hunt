# syntax=docker/dockerfile:1
FROM python:3.15-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY authzhunt ./authzhunt
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.15-slim
LABEL org.opencontainers.image.title="authzhunt" \
      org.opencontainers.image.description="Find broken authorization by replaying requests as other users" \
      org.opencontainers.image.source="https://github.com/Affan-cybersecuritist/authz-hunt" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="Mohamed Affan"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=build /dist/*.whl /tmp/
COPY authzhunt/examples /opt/authzhunt/examples
RUN pip install --no-cache-dir "$(ls /tmp/*.whl)[demo]" && rm /tmp/*.whl \
    && useradd --create-home --uid 10001 hunter
USER hunter
WORKDIR /work
ENTRYPOINT ["authzhunt"]
CMD ["--help"]
