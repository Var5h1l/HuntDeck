#!/usr/bin/env bash
# Starts a container image and asks it one question. Fails if the answer is wrong.
set -euo pipefail
id=$(docker run -d --read-only --cap-drop ALL -p 127.0.0.1:18080:8080 "$1")
trap 'docker rm -f "$id" >/dev/null' EXIT
for _ in $(seq 1 40); do curl -fs http://127.0.0.1:18080/healthz && break; sleep 0.5; done
# Read each answer to its end. In a pipe, grep stops at the first match and curl can fail because of that.
page=$(curl -fs http://127.0.0.1:18080/)
[[ $page == *'<title>'* ]]
answer=$(curl -fs -H 'content-type: application/json' -d '{"alert":"vssadmin.exe delete shadows /all /quiet"}' http://127.0.0.1:18080/api/triage)
[[ $answer == *'"level":"serious"'* ]]
echo 'image works'
