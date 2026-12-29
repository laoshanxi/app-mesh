#!/bin/sh

if [ -z "${APP_MESH_API_URL+x}" ]; then
	APP_MESH_API_URL="https://127.0.0.1:6060"
fi
case "$APP_MESH_API_URL" in
https://?*)
	;;
*)
	echo "appmesh-ui: APP_MESH_API_URL='$APP_MESH_API_URL' must be an https:// URL, for example https://127.0.0.1:6060 (the API upstream is TLS); exiting" >&2
	exit 1
	;;
esac

case "$APP_MESH_API_URL" in
*127.0.0.1* | *localhost* | *"[::1]"*)
	i=0
	until curl -ksk -o /dev/null --max-time 2 "$APP_MESH_API_URL/"; do
		i=$((i + 1))
		if [ "$i" -ge 60 ]; then
			echo "appmesh-ui: upstream $APP_MESH_API_URL unreachable after ${i}s, exiting to re-attach the live namespace" >&2
			exit 1
		fi
		sleep 1
	done
	echo "appmesh-ui: upstream $APP_MESH_API_URL is ready"
	(
		fails=0
		while kill -0 1 2>/dev/null; do
			sleep 10
			if ! kill -0 1 2>/dev/null; then
				exit 0
			fi
			if curl -sk -o /dev/null --max-time 2 "$APP_MESH_API_URL/"; then
				fails=0
			else
				fails=$((fails + 1))
				if [ "$fails" -ge 6 ]; then
					echo "appmesh-ui: upstream $APP_MESH_API_URL unreachable for ~60s, signaling nginx to exit" >&2
					kill -TERM 1 2>/dev/null || true
					exit 0
				fi
			fi
		done
	) </dev/null >/dev/null &
	;;
*) ;;
esac
