FROM node:22-alpine AS builder
WORKDIR /workspace
COPY package*.json ./
RUN npm install --legacy-peer-deps && npm cache clean --force
COPY . .
RUN npm run build

FROM nginx:stable-alpine
WORKDIR /usr/share/nginx/html
COPY --from=builder /workspace/dist/ /workspace/nginx/config.js.template ./
COPY nginx/default.conf.template /etc/nginx/templates/
COPY nginx/generate-cert.sh /docker-entrypoint.d/97-generate-cert.sh
COPY nginx/wait-upstream.sh /docker-entrypoint.d/98-wait-upstream.sh
COPY nginx/config.sh /docker-entrypoint.d/99-custom-config.sh
# The upgrade first: the base image snapshot ages while the Alpine repos it
# points at already carry the CVE fixes (zlib, busybox), so every build ships
# the current OS packages instead of the month-old pinned ones.
RUN apk upgrade --no-cache && apk add --no-cache curl openssl libcap && \
    chmod +x /docker-entrypoint.d/97-generate-cert.sh /docker-entrypoint.d/98-wait-upstream.sh /docker-entrypoint.d/99-custom-config.sh && \
    setcap cap_net_bind_service=+ep /usr/sbin/nginx && \
    chown -R nginx:nginx /var/cache/nginx /run /etc/nginx/conf.d /usr/share/nginx/html
USER nginx
ENV VUE_APP_TITLE="App Mesh" APP_MESH_API_URL="https://127.0.0.1:6060" APP_MESH_AUTH_URL="http://127.0.0.1:6065" PROXY_SSL_VERIFY="off" UI_PUBLIC_HOST="unset.invalid"
HEALTHCHECK --interval=30s --timeout=3s --start-period=65s --retries=3 \
    CMD curl -fsk https://localhost:443/health >/dev/null 2>&1 || exit 1
EXPOSE 443
