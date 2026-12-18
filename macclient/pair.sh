#!/bin/bash
# Exchange only public certificates through the existing verified SSH alias.
set -euo pipefail
umask 077
host=${1:?Укажите SSH-алиас}
client=${2:?Укажите путь к mpclient}
remote=${3:?Укажите папку установки относительно домашнего каталога Linux}
[[ "$host" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ && "$remote" =~ ^[a-zA-Z0-9_.-][a-zA-Z0-9_./-]*$ && "$remote" != *..* ]] || exit 2
dir="$HOME/Library/Application Support/MultiPassport2"
if [[ -e "$dir" ]]; then echo "Папка клиента уже существует. Повторная регистрация отменена." >&2; exit 1; fi
mkdir -p "$(dirname "$dir")"
tmp=$(mktemp -d "$dir.new.XXXXXX")
trap 'rm -f "$tmp/identity.pem" "$tmp/client.crt" "$tmp/server.crt" "$tmp/endpoint"; rmdir "$tmp" 2>/dev/null || true' EXIT
"$client" -dir "$tmp" init > "$tmp/client.crt"
options=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8)
ssh "${options[@]}" "$host" "set -eu; umask 077; cd '$remote'
mkdir device
cat > device/client.crt
bin/mpclient -dir device init-server > device/server.crt
set -- \$SSH_CONNECTION
python3 - \"\$1\" \"\$3\" <<'PY'
import json,ipaddress,sys
data=json.load(open('src/deploy/mac-pilot.example.json'))
src,dst=map(ipaddress.IPv4Address,sys.argv[1:])
assert src.is_private and dst.is_private and not src.is_loopback and not dst.is_loopback
data.update(source=str(src),listen=str(dst)+':18784')
with open('device/profile.json','x') as f: json.dump(data,f,ensure_ascii=False,indent=2)
PY
cat device/server.crt" < "$tmp/client.crt" > "$tmp/server.crt"
ssh "${options[@]}" "$host" "cd '$remote' && python3 -c 'import json; print(json.load(open(\"device/profile.json\"))[\"listen\"])'" > "$tmp/endpoint"
test -s "$tmp/endpoint" && test -s "$tmp/server.crt"
mv "$tmp" "$dir"
trap - EXIT
echo "Адрес сервера · $(cat "$dir/endpoint")"
