#!/usr/bin/env bash
# ARTEX-Ultra — Lab de test : up + vérifications.
#
# 1. Crée le réseau docker ARTEX si absent, puis démarre les cibles vulnérables
#    (docker-compose.lab.yml).
# 2. Attend que chaque cible réponde depuis l'HÔTE (ports publiés 18800-18804).
# 3. Vérifie que l'AGENT (conteneur ARTEX) joint chaque cible via le DNS interne.
#    C'est le test qui compte : 127.0.0.1 est injoignable depuis un conteneur,
#    seule l'URL DNS (http://juice-shop:3000 …) doit marcher pour lui.
#
# Usage : ARTEX_AGENT_CONTAINER=artex-ultra-artex-1 bash lab/up.sh
set -u

COMPOSE_FILE="docker-compose.lab.yml"
NETWORK="${ARTEX_NETWORK:-artex-ultra_default}"
AGENT_CONTAINER="${ARTEX_AGENT_CONTAINER:-artex-ultra-artex-1}"

# host_port:container_port name
TARGETS=(
  "18800:3000 juice-shop"
  "18801:80 dvwa"
  "18802:80 bwapp"
  "18803:8080 webgoat"
  "18804:80 mutillidae"
)

cd "$(dirname "$0")/.."

echo "== [1/3] réseau + cibles =="
if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  echo "création du réseau $NETWORK"
  docker network create "$NETWORK" || exit 1
fi
ARTEX_NETWORK="$NETWORK" docker compose -f "$COMPOSE_FILE" up -d || exit 1

echo "== [2/3] ready-check depuis l'hôte =="
for spec in "${TARGETS[@]}"; do
  port="${spec%%:*}"           # host_port avant le premier ':'
  name="${spec##* }"
  ok=0
  for _ in $(seq 1 60); do
    code=$(curl -s -o /dev/null -m 3 -w "%{http_code}" "http://127.0.0.1:$port/" || true)
    if [ "$code" != "000" ] && [ -n "$code" ]; then
      echo "  $name : HTTP $code (port $port) ✔"
      ok=1
      break
    fi
    sleep 3
  done
  [ "$ok" = "1" ] || echo "  $name : PAS PRÊT (port $port) ✘"
done

echo "== [3/3] visibilité depuis l'agent (DNS interne) =="
if ! docker ps --format '{{.Names}}' | grep -qx "$AGENT_CONTAINER"; then
  echo "  conteneur agent '$AGENT_CONTAINER' absent (ARTEX pas up ?) — skip"
  exit 0
fi
for spec in "${TARGETS[@]}"; do
  name="${spec##* }"
  hp="${spec%% *}"
  cport="${hp#*:}"
  code=$(docker exec "$AGENT_CONTAINER" curl -s -o /dev/null -m 5 -w "%{http_code}" \
    "http://$name:$cport/" 2>/dev/null)
  code="${code:-000}"
  if [ "$code" != "000" ] && [ -n "$code" ]; then
    echo "  http://$name:$cport → HTTP $code ✔"
  else
    echo "  http://$name:$cport → INJOIGNABLE depuis l'agent ✘"
  fi
done

echo "Lab prêt. Goals d'exemple pour une tâche ARTEX :"
echo "  Find and prove at least one exploitable vulnerability in the web application"
echo "  at http://juice-shop:3000, including concrete evidence (PoC request)."
