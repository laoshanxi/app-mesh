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

valid_public_host() {
	_host=$1
	[ -n "$_host" ] || return 1
	while [ -n "$_host" ]; do
		_char=${_host%"${_host#?}"}
		_host=${_host#?}
		case "$_char" in
		[A-Za-z0-9._:-]|\[|\]|\\) ;;
		*) return 1 ;;
		esac
	done
	return 0
}

escape_regex() {
	printf '%s' "$1" | sed \
		-e 's/\\\././g' -e 's/\\\[/[/g' -e 's/\\\]/]/g' \
		-e 's/\\/\\\\/g' \
		-e 's/\./\\\./g' -e 's/\[/\\[/g' -e 's/\]/\\]/g'
}

public_host_line=''
if [ -n "${UI_PUBLIC_HOST:-}" ]; then
	if ! valid_public_host "$UI_PUBLIC_HOST"; then
		echo "appmesh-ui: UI_PUBLIC_HOST=$UI_PUBLIC_HOST is not a valid hostname[:port]" >&2
		exit 1
	fi
	public_host_line="    ~*^$(escape_regex "$UI_PUBLIC_HOST")(:[0-9]+)?\$      \$http_host;"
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
