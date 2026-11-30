#!/bin/sh
# The no-network code-analyzer sandbox.
#   deploy/sandbox/sandbox.sh up       build and start; the page is at http://127.0.0.1:8766/
#   deploy/sandbox/sandbox.sh check    prove: no network, the model channel works, and it is narrow
#   deploy/sandbox/sandbox.sh run ...  a one-off code-analyzer command inside (e.g. run doctor)
#   deploy/sandbox/sandbox.sh logs | down
# State lives in $SANDBOX_HOME (default ~/.code-analyzer-sandbox), apart from ~/.code-analyzer.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SANDBOX_HOME="${SANDBOX_HOME:-$HOME/.code-analyzer-sandbox}"
export SANDBOX_HOME
compose() { docker compose -f "$HERE/compose.yaml" "$@"; }

prepare() {
    mkdir -p "$SANDBOX_HOME/data" "$SANDBOX_HOME/bridge"
    chmod 700 "$SANDBOX_HOME" "$SANDBOX_HOME/bridge"
    settings="$SANDBOX_HOME/data/settings.toml"
    [ -e "$settings" ] && return
    # The model name follows the host's settings; the endpoint is the sandbox's own loopback door.
    model=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb")).get("local_model",{}).get("name",""))' \
        "$HOME/.code-analyzer/settings.toml" 2>/dev/null || true)
    cat > "$settings" <<EOF
# The sandbox's code-analyzer settings (see code_analyzer/settings.py).
# The container has no network: 127.0.0.1:4000 is a socket to the bridge, which passes /litellm/* only.
port = 8766
# Where the bench gateway publishes this page (its Caddyfile: /code-analyzer-sandbox/ -> 127.0.0.1:8766).
web_url = "${SANDBOX_WEB_URL:-http://192.168.5.34:8787/code-analyzer-sandbox/}"

[local_model]
endpoint = "http://127.0.0.1:4000/litellm/v1"
name = "${model:-qwen3.8-27b-uncensored}"
api_key_env = "LITELLM_API_KEY"
EOF
}

check() {
    compose exec -T analyzer python3 - <<'EOF'
import os, socket, urllib.request, urllib.error
ok = True
def say(good, text):
    global ok
    ok &= good
    print(("PASS " if good else "FAIL ") + text)

nics = sorted(os.listdir("/sys/class/net"))
say(nics == ["lo"], f"network interfaces: {nics}")
for host, port in [("192.168.5.34", 8787), ("192.168.5.10", 4443), ("1.1.1.1", 443), ("example.com", 80)]:
    try:
        socket.create_connection((host, port), timeout=3).close()
        say(False, f"direct connect {host}:{port} succeeded")
    except OSError as error:
        say(True, f"direct connect {host}:{port} refused ({error.__class__.__name__})")

key = os.environ.get("LITELLM_API_KEY", "")
def get(path):
    request = urllib.request.Request("http://127.0.0.1:4000" + path, headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except OSError as error:
        return str(error)

say(get("/litellm/v1/models") == 200, "model channel: /litellm/v1/models -> 200")
for path in ["/", "/code-analyzer/", "/litellm/../code-analyzer/", "/litellm/%2e%2e/code-analyzer/", "/hermes/"]:
    status = get(path)
    say(status in (403, 404) and path != "/litellm/v1/models", f"channel is narrow: {path} -> {status}")
raise SystemExit(0 if ok else 1)
EOF
}

case "${1:-}" in
    up) prepare; compose up -d --build; echo "page: http://127.0.0.1:8766/   data: $SANDBOX_HOME/data" ;;
    down) compose down ;;
    logs) compose logs -f ;;
    check) check ;;
    run) shift; prepare; compose run --rm analyzer "$@" ;;
    *) sed -n '2,7p' "$0"; exit 2 ;;
esac
