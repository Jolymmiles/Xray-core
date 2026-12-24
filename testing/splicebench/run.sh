#!/bin/bash
# Server CPU of downloads, for several Xray server builds in turn.
#
#   MIHOMO=/path/to/mihomo testing/splicebench/run.sh "-n 20 -pages" main=/path/to/xray new=/path/to/xray
#
# The first argument goes to the load (splicebench -h), the others name the
# builds. The environment sets the rest:
#   WAY=vision|socks       through Mihomo with Vision, or SOCKS to freedom directly
#   SECURITY=tls|reality   what carries Vision
#   NETEM="delay 25ms"     of each direction between client and server
#   ROUNDS=5  SERVER_CPUS=0,1  CLIENT_CPUS=2-7  LOAD_CPUS=8-15
#
# Client, server and target run in network namespaces of their own, joined by
# veth pairs with MTU 1500; the host's network is not touched and root is not
# needed. Run it on an idle machine.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${WAY:=vision}" "${SECURITY:=tls}" "${NETEM:=}" "${ROUNDS:=5}"
: "${SERVER_CPUS:=0,1}" "${CLIENT_CPUS:=2-7}" "${LOAD_CPUS:=8-15}"

if [ "${1:-}" != --round ]; then
	load=$1
	shift
	[ $# -gt 0 ] && [ -x "${MIHOMO:?path of the Mihomo binary}" ]
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	(cd "$here" && go build -o "$work/splicebench" .)
	export WAY SECURITY NETEM SERVER_CPUS CLIENT_CPUS LOAD_CPUS MIHOMO work
	for ((round = 0; round < ROUNDS; round++)); do
		for ((i = 0; i < $#; i++)); do # each round starts with another build
			n=$(((round + i) % $# + 1))
			unshare -rn "$0" --round "${!n}" "$load"
		done
	done | tee "$work/results" >&2
	"$work/splicebench" -mode report < "$work/results"
	exit
fi

name=${2%%=*} binary=${2#*=} load=$3
run=$(mktemp -d "$work/XXXXXX")
pids=()
trap 'kill "${pids[@]}" 2> /dev/null; wait 2> /dev/null' EXIT
namespace() {
	unshare -n sleep infinity &
	pids+=($!)
	until [ "$(readlink /proc/$!/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do sleep 0.01; done
}
namespace && server=$!
namespace && target=$!
on() { nsenter -t "$1" -n "${@:2}"; }

ip link set lo up
ip link add c0 type veth peer name c1 netns "$server"
ip addr add 10.8.0.1/24 dev c0 && ip link set c0 up
on "$server" ip addr add 10.8.0.2/24 dev c1 && on "$server" ip link set c1 up
on "$server" ip link add d0 type veth peer name d1 netns "$target"
on "$server" ip addr add 10.9.0.1/24 dev d0 && on "$server" ip link set d0 up
on "$target" ip addr add 10.9.0.2/24 dev d1 && on "$target" ip link set d1 up
if [ -n "$NETEM" ]; then
	# shellcheck disable=SC2086
	on "$server" tc qdisc add dev c1 root netem $NETEM limit 40000
	# shellcheck disable=SC2086
	tc qdisc add dev c0 root netem $NETEM limit 40000
fi

id=$("$binary" uuid)
if [ "$SECURITY" = reality ]; then
	keys=$("$binary" x25519)
	security="\"security\":\"reality\",\"realitySettings\":{\"target\":\"10.9.0.2:4443\",\"serverNames\":[\"target.example\"],\"shortIds\":[\"01\"],\"privateKey\":\"$(awk '/PrivateKey/{print $2}' <<< "$keys")\"}"
	# Upstream refuses a client without the post-quantum key share.
	client="reality-opts: {public-key: $(awk '/PublicKey/{print $NF}' <<< "$keys"), short-id: \"01\", support-x25519mlkem768: true}"
else
	security="\"security\":\"tls\",\"tlsSettings\":{\"certificates\":[$("$binary" tls cert -domain=target.example)]}"
	client='skip-cert-verify: true'
fi
cat > "$run/server.json" <<- EOF
	{"log":{"loglevel":"warning"},"stats":{},
	"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}},
	"inbounds":[
	{"listen":"10.8.0.2","port":8443,"protocol":"vless","streamSettings":{"network":"raw",$security},
	"settings":{"decryption":"none","clients":[{"id":"$id","flow":"xtls-rprx-vision","email":"bench"}]}},
	{"listen":"10.8.0.2","port":1081,"protocol":"socks","settings":{}}],
	"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}
EOF
cat > "$run/client.yaml" <<- EOF
	socks-port: 1080
	bind-address: 127.0.0.1
	mode: rule
	log-level: warning
	geo-auto-update: false
	proxies:
	  - {name: bench, type: vless, server: 10.8.0.2, port: 8443, uuid: $id, network: tcp, tls: true, flow: xtls-rprx-vision, servername: target.example, client-fingerprint: chrome, $client}
	rules: ["MATCH,bench"]
EOF

# Not through on: a function in the background is a shell, whose child stays.
nsenter -t "$target" -n taskset -c "$LOAD_CPUS" "$work/splicebench" -mode target > "$run/target.log" 2>&1 &
pids+=($!)
nsenter -t "$server" -n taskset -c "$SERVER_CPUS" "$binary" run -c "$run/server.json" > "$run/server.log" 2>&1 &
proxy=$!
pids+=("$proxy")
taskset -c "$CLIENT_CPUS" "$MIHOMO" -d "$run" -f "$run/client.yaml" > "$run/client.log" 2>&1 &
pids+=($!)

listens() { on "$1" ss -ltnH "sport = :$2" | grep -q .; }
for ((wait = 0; ; wait++)); do
	listens "$server" 1081 && listens "$target" 4443 && ss -ltnH 'sport = :1080' | grep -q . && break
	[ "$wait" -lt 200 ] || { tail "$run"/*.log >&2 && exit 1; }
	sleep 0.05
done
[ "$WAY" = socks ] && socks=10.8.0.2:1081 || socks=127.0.0.1:1080
# shellcheck disable=SC2086
result=$(taskset -c "$LOAD_CPUS" "$work/splicebench" -socks $socks -pid "$proxy" $load) # its failure ends the script
echo "$name $result"
