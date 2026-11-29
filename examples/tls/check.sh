#!/usr/bin/env bash
# TLS checks against a throwaway PostgreSQL cluster with a private CA.
#
#   CLOAK=target/release/cloak examples/tls/check.sh
#
# Needs openssl, initdb, pg_ctl and curl on PATH. Creates everything under a
# temporary directory and removes nothing outside it.
set -euo pipefail

CLOAK=${CLOAK:-target/release/cloak}
PORT=${PORT:-55433}
WEB=${WEB:-7272}
W=$(mktemp -d)
trap 'pg_ctl -D "$W/pg" -m fast stop >/dev/null 2>&1 || true; [ -n "${SP:-}" ] && kill "$SP" 2>/dev/null; rm -rf "$W"' EXIT

cert() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes "$@" 2>/dev/null; }
cert -x509 -keyout "$W/ca.key" -out "$W/ca.pem" -days 2 -subj "/CN=CloakDB Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
cert -x509 -keyout "$W/other.key" -out "$W/other.pem" -days 2 -subj "/CN=Unrelated CA"
cert -keyout "$W/server.key" -out "$W/server.csr" -subj "/CN=localhost"
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$W/ext.cnf"
openssl x509 -req -in "$W/server.csr" -CA "$W/ca.pem" -CAkey "$W/ca.key" -CAcreateserial \
  -out "$W/server.pem" -days 2 -extfile "$W/ext.cnf" 2>/dev/null
chmod 600 "$W/server.key"

PW=$(openssl rand -hex 16)
echo "$PW" > "$W/pw"
initdb -D "$W/pg" -U postgres --auth=scram-sha-256 --pwfile="$W/pw" >/dev/null
pg_ctl -D "$W/pg" -w -l "$W/pg.log" -o "-c listen_addresses=127.0.0.1 -c port=$PORT \
  -c unix_socket_directories=$W -c ssl=on -c ssl_cert_file=$W/server.pem -c ssl_key_file=$W/server.key" start >/dev/null

TOKEN=tls-check-service-token-not-a-secret
CLOAK_SERVER_TOKEN=$TOKEN "$CLOAK" serve --data-dir "$W/data" --listen "127.0.0.1:$WEB" > "$W/serve.log" 2>&1 &
SP=$!
for _ in $(seq 50); do curl -sf "http://127.0.0.1:$WEB/api/info" >/dev/null && break; sleep 0.1; done

json() { python3 -c 'import json,sys; print(json.dumps(open(sys.argv[1]).read()))' "$1"; }
CA=$(json "$W/ca.pem")
OTHER=$(json "$W/other.pem")
NAME="postgres://postgres:$PW@localhost:$PORT/postgres"
ADDR="postgres://postgres:$PW@127.0.0.1:$PORT/postgres"
fail=0

# expect <label> <ok|error> <text the response must contain> <request body>
expect() {
  local out
  out=$(curl -s -X POST "http://127.0.0.1:$WEB/api/connections/test" -H 'content-type: application/json' -H "authorization: Bearer $TOKEN" -d "$4")
  if [[ "$out" == *"\"ok\":true"* && $2 == ok || "$out" == *"\"error\""* && $2 == error ]] && [[ "$out" == *"$3"* ]]; then
    echo "ok    $1"
  else
    echo "FAIL  $1: $out"; fail=1
  fi
}

expect "sslmode=disable stays plain"          ok    '"tls":null'      "{\"url\":\"$NAME?sslmode=disable\"}"
expect "prefer verifies against system roots"  error UnknownIssuer    "{\"url\":\"$NAME\"}"
expect "verify-full with pasted CA"            ok    TLSv1            "{\"url\":\"$NAME?sslmode=verify-full\",\"ca_pem\":$CA}"
expect "require with sslrootcert file"         ok    TLSv1            "{\"url\":\"$NAME?sslmode=require&sslrootcert=$W/ca.pem\"}"
expect "key=value connection string"           ok    TLSv1            "{\"url\":\"host=localhost port=$PORT user=postgres password=$PW dbname=postgres sslmode=verify-full sslrootcert=$W/ca.pem\"}"
expect "unrelated CA is rejected"              error UnknownIssuer    "{\"url\":\"$NAME?sslmode=verify-full\",\"ca_pem\":$OTHER}"
expect "verify-full rejects a host mismatch"   error "not valid for name" "{\"url\":\"$ADDR?sslmode=verify-full\",\"ca_pem\":$CA}"
expect "verify-ca accepts a host mismatch"     ok    TLSv1            "{\"url\":\"$ADDR?sslmode=verify-ca\",\"ca_pem\":$CA}"
expect "verify-ca still checks the chain"      error UnknownIssuer    "{\"url\":\"$ADDR?sslmode=verify-ca\",\"ca_pem\":$OTHER}"
expect "malformed CA input"                    error "no certificate" "{\"url\":\"$NAME?sslmode=verify-full\",\"ca_pem\":\"not pem\"}"

exit $fail
