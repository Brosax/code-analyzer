#!/bin/sh
# Inside the no-network container: join loopback ports to the bridge's unix sockets, then run
# code-analyzer.  The container has no interface but lo, so these two sockets are its only doors:
#   127.0.0.1:4000 (model client)  -> /bridge/model.sock -> bridge -> gateway /litellm/* only
#   /bridge/web.sock (bridge, from the host's 127.0.0.1:8766) -> 127.0.0.1:8766 (the page)
set -eu
MODEL_PORT="${SANDBOX_MODEL_PORT:-4000}"
WEB_PORT="${SANDBOX_WEB_PORT:-8766}"

socat "TCP-LISTEN:${MODEL_PORT},bind=127.0.0.1,reuseaddr,fork" UNIX-CONNECT:/bridge/model.sock &
# Only the page takes the web socket: a one-off command (sandbox.sh run ...) must not steal it.
if [ "${1:-web}" = web ]; then
    socat UNIX-LISTEN:/bridge/web.sock,unlink-early,mode=600,fork "TCP:127.0.0.1:${WEB_PORT}" &
fi

exec code-analyzer "$@"
