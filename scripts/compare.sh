#!/usr/bin/env bash
# Black-box comparison with the lsof installed on the system. Starts a
# Python process that holds known files (a regular file, a deleted file, a
# directory, TCP and UDP sockets over IPv4 and IPv6, a unix socket, a pipe,
# an eventfd and a second thread), then runs lsof and lsof-rs with the same
# options on that process only and diffs the output. SIZE/OFF of the
# process's stdout and stderr is masked, since it grows while the cases run.
set -u

RS="${RS_BIN:-./target/release/lsof-rs}"
ORIG="${ORIG_BIN:-$(command -v lsof || true)}"

if [ -z "$ORIG" ] || [ ! -x "$ORIG" ]; then
    echo "lsof not found, skipping comparison"
    exit 0
fi
if [ ! -x "$RS" ]; then
    echo "build the release binary first: cargo build --release"
    exit 1
fi
if ! command -v python3 > /dev/null; then
    echo "python3 not found, skipping comparison"
    exit 0
fi

dir="$(mktemp -d /tmp/lsof-rs-compare.XXXXXX)"
cleanup() {
    [ -n "${holder:-}" ] && kill "$holder" 2> /dev/null
    rm -rf "$dir"
}
trap cleanup EXIT

python3 - "$dir" > "$dir/ready" 2> /dev/null <<'EOF' &
import os, socket, sys, threading, time
d = sys.argv[1]
keep = []
with open(os.path.join(d, "held.txt"), "w") as f:
    f.write("lsof-rs\n" * 64)
keep.append(open(os.path.join(d, "held.txt")))
keep.append(open(os.path.join(d, "gone.txt"), "w"))
os.unlink(os.path.join(d, "gone.txt"))
keep.append(os.open(d, os.O_RDONLY | os.O_DIRECTORY))
lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen()
cli = socket.create_connection(lst.getsockname()); srv, _ = lst.accept()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 0))
keep += [lst, cli, srv, udp]
try:
    l6 = socket.socket(socket.AF_INET6); l6.bind(("::1", 0)); l6.listen(); keep.append(l6)
except OSError:
    pass
ux = socket.socket(socket.AF_UNIX); ux.bind(os.path.join(d, "s.sock")); ux.listen(); keep.append(ux)
keep.append(os.pipe())
keep.append(os.eventfd(0))
threading.Thread(target=time.sleep, args=(3600,), daemon=True).start()
print(lst.getsockname()[1], flush=True)
time.sleep(3600)
EOF
holder=$!
for _ in $(seq 50); do
    [ -s "$dir/ready" ] && break
    sleep 0.1
done
port="$(cat "$dir/ready")"
P="$holder"

pass=0
diffs=0
lines=0
same=0

# Masks SIZE/OFF on the lines for the holder's stdout and stderr (column
# output) and the s/o fields that follow them (field output).
normalize() {
    tr '\0' '|' | sed -e 's/[[:space:]]*$//' |
        awk '/ [012][rwu] / && !/held|gone|compare/ { $7 = "*" } { print }'
}

run_case() {
    local label="$1"
    shift
    local a b
    a="$("$ORIG" "$@" 2> /dev/null | normalize)"
    b="$("$RS" "$@" 2> /dev/null | normalize)"
    local na nb
    na="$(printf '%s\n' "$a" | grep -c .)"
    nb="$(printf '%s\n' "$b" | grep -c .)"
    local common
    common="$(comm -12 <(printf '%s\n' "$a" | sort) <(printf '%s\n' "$b" | sort) | grep -c .)"
    lines=$((lines + (na > nb ? na : nb)))
    same=$((same + common))
    if [ "$a" = "$b" ]; then
        echo "ok    $label"
        pass=$((pass + 1))
    else
        echo "DIFF  $label"
        diff <(printf '%s\n' "$a") <(printf '%s\n' "$b") | head -8
        diffs=$((diffs + 1))
    fi
}

run_case "all files" -p "$P"
run_case "no host or port names" -n -P -p "$P"
run_case "numeric UIDs" -l -p "$P"
run_case "sizes" -s -p "$P"
run_case "offsets" -o -p "$P"
run_case "PGID and PPID columns" -g -R -p "$P"
run_case "Internet files" -a -p "$P" -i
run_case "IPv4 only" -a -p "$P" -i4
run_case "IPv6 only" -a -p "$P" -i6
run_case "UDP only" -a -p "$P" -iUDP
run_case "TCP listeners" -a -p "$P" -iTCP -sTCP:LISTEN
run_case "established TCP" -a -p "$P" -iTCP -sTCP:ESTABLISHED
run_case "a port" -a -p "$P" -i ":$port"
run_case "a host" -a -p "$P" -n -i @127.0.0.1
run_case "unix sockets" -a -p "$P" -U
run_case "FD range" -a -p "$P" -d 0-12
run_case "FD exclusion" -a -p "$P" -d '^mem,^txt'
run_case "command prefix" -a -p "$P" -c python
run_case "user" -a -p "$P" -u "$(id -un)"
run_case "deleted files" -a -p "$P" +L1
run_case "file name" -a -p "$P" "$dir/held.txt"
run_case "unix socket name" -a -p "$P" "$dir/s.sock"
run_case "+D directory" -a -p "$P" +D "$dir"
run_case "+d directory" -a -p "$P" +d "$dir"
run_case "field output" -F -p "$P"
run_case "selected fields" -Fpcfn -p "$P"
run_case "NUL field output" -F0 -a -p "$P" -i
run_case "terse" -t -a -p "$P" -i
run_case "PID exclusion" -t -a -c python3 -p "^$P"
run_case "exit status, no such PID" -p 999999999

for args in "-p $P" "-p 999999999" "-a -p $P -i :1" "/nonexistent" "-u no-such-user-here"; do
    # shellcheck disable=SC2086
    "$ORIG" $args > /dev/null 2>&1
    a=$?
    # shellcheck disable=SC2086
    "$RS" $args > /dev/null 2>&1
    b=$?
    if [ "$a" = "$b" ]; then
        echo "ok    exit status $a for: $args"
        pass=$((pass + 1))
    else
        echo "DIFF  exit status for: $args (lsof $a, lsof-rs $b)"
        diffs=$((diffs + 1))
    fi
done

echo
echo "cases matched: $pass  differing: $diffs"
echo "lines matched: $same of $lines"
echo
echo "Known intentional differences (not run above):"
echo "  - -K without -a lists the tasks of the selected processes, not of all of them"
echo "  - -c /regex/, +E/-E, -N, +m and -Z are not supported; -b, -C, -O, -S, -V and -x are ignored"
echo "  - --json is an addition"
