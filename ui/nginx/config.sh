#!/bin/sh

envsubst </usr/share/nginx/html/config.js.template >/usr/share/nginx/html/config.js

if [ "${PROXY_SSL_VERIFY:-off}" = "on" ] && [ -z "${APP_MESH_API_CA:-}" ]; then
	echo "appmesh-ui: PROXY_SSL_VERIFY=on needs APP_MESH_API_CA (a mounted CA bundle), exiting" >&2
	exit 1
fi
if [ -n "${APP_MESH_API_CA:-}" ]; then
	if [ -f "$APP_MESH_API_CA" ]; then
		cat >/etc/nginx/conf.d/00-upstream-ca.conf <<EOF
proxy_ssl_trusted_certificate $APP_MESH_API_CA;
proxy_ssl_verify_depth 2;
EOF
		echo "appmesh-ui: API upstream verification against $APP_MESH_API_CA"
	else
		echo "appmesh-ui: APP_MESH_API_CA=$APP_MESH_API_CA not found, exiting" >&2
		exit 1
	fi
fi

public_host_line=''
if [ -n "${UI_PUBLIC_HOST:-}" ]; then
	public_host_line="    ~*^${UI_PUBLIC_HOST}(:[0-9]+)?\$      \$http_host;"
	echo "appmesh-ui: 497 bounce whitelist includes UI_PUBLIC_HOST=${UI_PUBLIC_HOST}"
fi
cat >/etc/nginx/conf.d/00-bounce-host.conf <<EOF
map \$http_host \$bounce_host {
    default                        \$server_name;
    ~*^localhost(:[0-9]+)?\$        \$http_host;
    ~*^127\.0\.0\.1(:[0-9]+)?\$     \$http_host;
    ~*^\[::1\](:[0-9]+)?\$          \$http_host;
${public_host_line}
}
EOF
