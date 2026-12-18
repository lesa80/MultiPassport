# Sourced only by maintenance commands. Never infer the host from an SSH reply.
: "${MP_HOST:?Укажите SSH-алиас в MP_HOST}"
expected="${MP_EXPECTED_HOST:-$MP_HOST}"
for name in "$MP_HOST" "$expected"; do
    if [[ ! "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$ ]]; then
        echo "Некорректное имя сервера или SSH-алиас" >&2
        exit 2
    fi
done
export MP_HOST
