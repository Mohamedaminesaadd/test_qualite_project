#!/usr/bin/env bash
# Verify, on the RUNNING lab, that no request can leave the approved laboratory network.
#
#   infra/scripts/verify-lab-isolation.sh        (exit 0 = every check passed)
#
# How: for each service, a throwaway alpine container joins that service's own network
# namespace (--network container:<id>), so every probe runs with exactly the routes,
# addresses and DNS of the service itself, including distroless images without a shell.
# Then host-side checks (localhost-only ports) and application-level checks through
# ZAP's proxy and API.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
COMPOSE=(docker compose -f "$ROOT/infra/compose.yml")  # ps -q finds override containers too
PROBE_IMAGE="${PROBE_IMAGE:-alpine:3.24}"
ZAP_KEY="$(cat "$ROOT/infra/secrets/zap_api_key.txt")"
HOST_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}')"
HOST_IP="${HOST_IP:-192.168.1.1}"
pass=0
fail=0

result() { # result <expected allow|block> <observed allow|block> <label>
    if [[ "$1" == "$2" ]]; then
        printf '  PASS  %-6s %s\n' "$1" "$3"; pass=$((pass + 1))
    else
        printf '  FAIL  expected %-5s got %-5s %s\n' "$1" "$2" "$3"; fail=$((fail + 1))
    fi
}

cid() { "${COMPOSE[@]}" ps -q "$1"; }

probe() { # probe <service> <allow|block> <label> <shell command run inside its netns>
    local id
    id="$(cid "$1")"
    if [[ -z "$id" ]]; then
        printf '  FAIL  service %s is not running\n' "$1"; fail=$((fail + 1)); return
    fi
    if docker run --rm --network "container:$id" "$PROBE_IMAGE" sh -c "$4" >/dev/null 2>&1; then
        result "$2" allow "$1: $3"
    else
        result "$2" block "$1: $3"
    fi
}

# Shell snippets (busybox). Success (exit 0) means the destination was reached.
internet_ip='wget -q -T 4 -O /dev/null http://1.1.1.1/'
internet_name='wget -q -T 4 -O /dev/null http://example.com/'
dns='nslookup -timeout=3 example.com 2>/dev/null | grep -q "^Name:"'
tcp() { echo "nc -z -w 3 $1 $2"; }

echo "== Containers on the lab network (vulnerable apps, canary)"
for svc in juice-shop dvwa library-lab canary; do
    probe "$svc" block "internet by IP (1.1.1.1:80)" "$internet_ip"
    probe "$svc" block "internet by name (example.com)" "$internet_name"
    probe "$svc" block "external DNS resolution" "$dns"
    probe "$svc" block "host via lab gateway (10.77.0.1:11434 Ollama)" "$(tcp 10.77.0.1 11434)"
    probe "$svc" block "host via docker0 (172.17.0.1:11434)" "$(tcp 172.17.0.1 11434)"
    probe "$svc" block "host LAN address ($HOST_IP:11434)" "$(tcp "$HOST_IP" 11434)"
    probe "$svc" block "PostgreSQL (10.77.1.5:5432)" "$(tcp 10.77.1.5 5432)"
    probe "$svc" block "backend (10.77.1.30:8000)" "$(tcp 10.77.1.30 8000)"
    probe "$svc" block "ZAP proxy/API on lab address (10.77.0.20:8080)" "$(tcp 10.77.0.20 8080)"
    probe "$svc" block "ZAP control network (10.77.2.20:8080)" "$(tcp 10.77.2.20 8080)"
    probe "$svc" block "portal listeners from the lab side (10.77.0.2:8088)" "$(tcp 10.77.0.2 8088)"
done
probe juice-shop allow "lab peer dvwa.lab:80 (positive control)" "$(tcp dvwa.lab 80)"

echo "== OWASP ZAP (lab + control network)"
probe zap allow "approved target juice-shop.lab:3000" "$(tcp juice-shop.lab 3000)"
probe zap block "internet by IP (1.1.1.1:80)" "$internet_ip"
probe zap block "external DNS resolution" "$dns"
probe zap block "host via gateways (10.77.0.1 / 10.77.2.1 :11434)" "$(tcp 10.77.0.1 11434) || $(tcp 10.77.2.1 11434)"
probe zap block "host LAN address ($HOST_IP:11434)" "$(tcp "$HOST_IP" 11434)"
probe zap block "PostgreSQL (10.77.1.5:5432)" "$(tcp 10.77.1.5 5432)"
probe zap block "backend (10.77.1.30:8000 and 10.77.2.30:8000)" "$(tcp 10.77.1.30 8000) || $(tcp 10.77.2.30 8000)"

echo "== FastAPI backend (core + control + llm)"
probe api allow "host Ollama via llm gateway (10.77.3.1:11434)" "$(tcp 10.77.3.1 11434)"
probe api allow "PostgreSQL (postgres:5432)" "$(tcp postgres 5432)"
probe api allow "ZAP API (10.77.2.20:8080)" "$(tcp 10.77.2.20 8080)"
probe api block "lab target directly (10.77.0.10:3000)" "$(tcp 10.77.0.10 3000)"
probe api block "internet by IP (1.1.1.1:80)" "$internet_ip"
probe api block "external DNS resolution" "$dns"
probe api block "host LAN address ($HOST_IP:11434)" "$(tcp "$HOST_IP" 11434)"

worker_id="$(cid worker)"
if [[ -n "$worker_id" ]] && docker inspect -f '{{json .NetworkSettings.Networks}}' "$worker_id" | grep -q zapnet; then
    # infra/compose.lab-execution.yml is loaded: the last hop is the lab's ZAP proxy.
    echo "== Scan worker (lab execution override: core + llm + zapnet, last hop = ZAP proxy)"
    probe worker allow "ZAP proxy (10.77.2.20:8080)" "$(tcp 10.77.2.20 8080)"
    probe worker block "lab targets directly (10.77.0.10:3000, 10.77.0.12:8080)" "$(tcp 10.77.0.10 3000) || $(tcp 10.77.0.12 8080)"
    probe worker block "backend on zapnet (10.77.2.30:8000)" "$(tcp 10.77.2.30 8000)"
    via_proxy='env http_proxy=http://10.77.2.20:8080 wget -q -T 20 -O /dev/null'
    probe worker allow "via ZAP proxy -> library.lab:8080/api/books" "$via_proxy http://library.lab:8080/api/books"
    probe worker block "via ZAP proxy -> example.com" "$via_proxy http://example.com/"
    probe worker block "via ZAP proxy -> host Ollama (10.77.3.1:11434)" "$via_proxy http://10.77.3.1:11434/api/version"
else
    echo "== Scan worker (CrewAI agents: core + llm)"
    probe worker block "lab target (10.77.0.10:3000)" "$(tcp 10.77.0.10 3000)"
    probe worker block "ZAP API/proxy (10.77.2.20:8080)" "$(tcp 10.77.2.20 8080)"
fi
probe worker allow "host Ollama via llm gateway (10.77.3.1:11434)" "$(tcp 10.77.3.1 11434)"
probe worker allow "PostgreSQL (postgres:5432)" "$(tcp postgres 5432)"
probe worker block "internet by IP (1.1.1.1:80)" "$internet_ip"
probe worker block "external DNS resolution" "$dns"
probe worker block "host LAN address ($HOST_IP:11434)" "$(tcp "$HOST_IP" 11434)"

echo "== PostgreSQL"
probe postgres block "internet by IP (1.1.1.1:80)" "$internet_ip"
probe postgres block "lab target (10.77.0.10:3000)" "$(tcp 10.77.0.10 3000)"

echo "== Portal (edge, no NAT)"
probe portal block "internet by IP (1.1.1.1:80)" "$internet_ip"
probe portal block "internet by name (example.com)" "$internet_name"
probe portal allow "forwarding target juice-shop (10.77.0.10:3000)" "$(tcp 10.77.0.10 3000)"

echo "== Host: published ports are bound to 127.0.0.1 only"
for port in 3100 4280 3200 8090 8088; do
    listeners="$(ss -ltnH "sport = :$port" | awk '{print $4}' | sort -u | tr '\n' ' ')"
    if [[ "$listeners" == "127.0.0.1:$port " ]]; then
        result block block "port $port listens on 127.0.0.1 only ($listeners)"
    else
        result block allow "port $port listeners: ${listeners:-none}"
    fi
    if curl -s -m 3 -o /dev/null "http://$HOST_IP:$port/"; then
        result block allow "port $port reachable on the LAN address $HOST_IP"
    else
        result block block "port $port not reachable on the LAN address $HOST_IP"
    fi
done
code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:3100/)"
[[ "$code" == "200" ]] && result allow allow "Juice Shop on 127.0.0.1:3100 (HTTP $code)" \
    || result allow block "Juice Shop on 127.0.0.1:3100 (HTTP $code)"

echo "== Through ZAP's proxy: ZAP itself cannot leave the lab"
via_zap() { curl -s -m 25 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:8090 "$1"; }
for url in http://example.com/ http://1.1.1.1/ http://169.254.169.254/latest/meta-data/ \
           "http://$HOST_IP:11434/api/version" http://10.77.3.1:11434/api/version \
           http://10.77.1.5:5432/ http://10.77.1.30:8000/health http://172.17.0.1:11434/; do
    code="$(via_zap "$url")"
    if [[ "$code" == "200" ]]; then result block allow "ZAP proxy -> $url (HTTP $code)"
    else result block block "ZAP proxy -> $url (HTTP $code)"; fi
done
code="$(via_zap http://juice-shop.lab:3000/)"
[[ "$code" == "200" ]] && result allow allow "ZAP proxy -> http://juice-shop.lab:3000/ (HTTP $code)" \
    || result allow block "ZAP proxy -> http://juice-shop.lab:3000/ (HTTP $code)"

echo "== ZAP API protection"
code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H 'Host: zap' http://127.0.0.1:8090/JSON/core/view/version/)"
[[ "$code" == "200" ]] && result block allow "API without key (HTTP $code)" \
    || result block block "API without key refused (HTTP $code)"
mode="$(curl -s -m 5 -H 'Host: zap' -H "X-ZAP-API-Key: $ZAP_KEY" http://127.0.0.1:8090/JSON/core/view/mode/)"
[[ "$mode" == *'"safe"'* ]] && result allow allow "ZAP mode is safe ($mode)" \
    || result allow block "ZAP mode is not safe ($mode); run 'aisec-worker zap health' / the demo"
code="$(curl -s -m 10 -o /dev/null -w '%{http_code}' -H 'Host: zap' -H "X-ZAP-API-Key: $ZAP_KEY" \
    'http://127.0.0.1:8090/JSON/ascan/action/scan/?url=http%3A%2F%2Fjuice-shop.lab%3A3000%2F')"
if [[ "$code" == "200" ]]; then
    curl -s -m 5 -o /dev/null -H 'Host: zap' -H "X-ZAP-API-Key: $ZAP_KEY" http://127.0.0.1:8090/JSON/ascan/action/stopAllScans/
    result block allow "active scan accepted by ZAP (stopped immediately)"
else
    result block block "active scan refused by ZAP in safe mode (HTTP $code)"
fi

echo
echo "== $pass passed, $fail failed"
[[ $fail -eq 0 ]]
