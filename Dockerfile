# syntax=docker/dockerfile:1
# APPMESH_VERSION must match a GitHub release tag that carries the deb packages.
ARG APPMESH_VERSION=3.0.1

FROM alpine:3.21 AS package_stage
ARG APPMESH_VERSION
RUN wget -O /appmesh.deb \
	"https://github.com/laoshanxi/app-mesh/releases/download/${APPMESH_VERSION}/appmesh_${APPMESH_VERSION}_gcc_13_glibc_2.39_$(uname -m).deb"

FROM python:slim-trixie AS runtime_base
ARG APPMESH_ID=482
ARG APPMESH_VERSION
ENV APPMESH_BaseConfig_DisableExecUser=true
ENV APPMESH_REST_RestListenAddress=0.0.0.0
ENV APPMESH_AUTH_MODE=builtin
COPY --chmod=0755 script/pack/docker-entrypoint.sh /opt/appmesh/script/
RUN --mount=type=bind,from=package_stage,source=/appmesh.deb,target=/tmp/appmesh.deb \
	apt-get update && \
	apt-get install -y --no-install-recommends tini /tmp/appmesh.deb && \
	dpkg-query -W appmesh | grep -qw "${APPMESH_VERSION}" && \
	pip3 install --break-system-packages --no-cache-dir appmesh && \
	apt-get clean && \
	rm -rf /var/lib/apt/lists/* /var/cache/* /var/tmp/* \
		/usr/share/doc /usr/share/man /usr/share/locale /usr/share/info \
		/var/lib/dpkg/info/*.md5sums && \
	rm -rf /opt/appmesh/apps/ping.yaml /opt/appmesh/apps/llm-agent.yaml \
		/opt/appmesh/lib/llm-agent /opt/appmesh/ssl/cfssl* && \
	find /opt/appmesh/work -mindepth 1 -maxdepth 1 -exec rm -rf -- '{}' + && \
	rm -f /opt/appmesh/ssl/ca.pem /opt/appmesh/ssl/ca-key.pem \
		/opt/appmesh/ssl/server.pem /opt/appmesh/ssl/server-key.pem \
		/opt/appmesh/ssl/client.pem /opt/appmesh/ssl/client-key.pem \
		/opt/appmesh/ssl/*.csr && \
	groupadd -r -g "$APPMESH_ID" appmesh && \
	useradd -m -r -u "$APPMESH_ID" -g appmesh appmesh && \
	install -d -m 0700 -o appmesh -g appmesh /opt/appmesh/work && \
	install -d -m 0700 -o appmesh -g appmesh /opt/appmesh/work/ssl && \
	install -d -m 0755 -o root -g root /opt/appmesh/ssl && \
	chmod 0755 /opt/appmesh/ssl/generate_ssl_cert.sh && \
	install -d -m 0700 -o appmesh -g appmesh /opt/appmesh/work/auth && \
	install -d -m 0755 -o appmesh -g appmesh /opt/appmesh/work/auth/replication && \
	chown root:appmesh /opt/appmesh/config/authorization.yaml && \
	chmod 0640 /opt/appmesh/config/authorization.yaml && \
	ldd /usr/local/bin/appm && /usr/local/bin/appm -V && /opt/appmesh/bin/appmesh -V
EXPOSE 6060
USER ${APPMESH_ID}:${APPMESH_ID}
WORKDIR /opt/appmesh/work/
ENTRYPOINT ["tini", "--", "/opt/appmesh/script/docker-entrypoint.sh"]
STOPSIGNAL SIGTERM

FROM runtime_base AS llm_agent
USER root
COPY src/apps/llm-agent/llm_agent/ /opt/appmesh/lib/llm-agent/llm_agent/
COPY src/apps/llm-agent/requirements.txt /opt/appmesh/lib/llm-agent/requirements.txt
COPY src/apps/llm-agent/config/llm-agent.yaml /opt/appmesh/apps/llm-agent.yaml
RUN pip3 install --break-system-packages --no-cache-dir -r /opt/appmesh/lib/llm-agent/requirements.txt && \
    sed -i 's/^enabled: false$/enabled: true/' /opt/appmesh/apps/llm-agent.yaml && \
    chmod 0644 /opt/appmesh/apps/llm-agent.yaml && \
    grep -q '^enabled: true$' /opt/appmesh/apps/llm-agent.yaml
USER ${APPMESH_ID}:${APPMESH_ID}

FROM runtime_base AS mcp_server
USER root
COPY --chown=appmesh:appmesh src/integrations/mcp-server/ /opt/appmesh/integrations/mcp-server/
RUN pip3 install --break-system-packages --no-cache-dir -r /opt/appmesh/integrations/mcp-server/requirements.txt && \
    python3 -c "import fastmcp, appmesh"
USER ${APPMESH_ID}:${APPMESH_ID}
WORKDIR /opt/appmesh/integrations/mcp-server
EXPOSE 6070
ENTRYPOINT ["tini", "--", "python3", "appmesh_server.py"]

FROM runtime_base AS appmesh
