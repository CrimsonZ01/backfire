FROM python:3.13-alpine
RUN adduser -D -u 10001 backfire && mkdir /data && chown backfire /data
WORKDIR /app
COPY backfire/ backfire/
COPY backfire.toml /etc/backfire/backfire.toml
USER backfire
VOLUME /data
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8088/health || exit 1
ENTRYPOINT ["python", "-m", "backfire"]
