#!/bin/sh
# Use names that disagree with local lookups, including for uid 0.
set -eu
export LC_ALL=C
ausearch=${AUSEARCH:-../ausearch}
input=$(mktemp)
trap 'rm -f "$input"' EXIT
sep=$(printf '\035')

cat > "$input" <<EOF
type=DAEMON_END msg=audit(1710000000.001:1): op=terminate auid=4225 uid=0 \
ses=3 pid=10 res=success${sep}AUID="root" UID="remote"
type=CONFIG_CHANGE msg=audit(1710000003.001:2): auid=0 ses=1 op=add_rule \
list=4 res=1${sep}AUID="admin"
type=SYSCALL msg=audit(1710000003.001:2): arch=c000003e syscall=43 success=yes \
exit=0 a0=3 a1=0 ppid=10 pid=11 auid=4225 uid=4225 euid=4225 comm="auditctl" \
exe="/usr/bin/auditctl" key=(null)${sep}SYSCALL=sendto AUID="login" UID="root" \
EUID="effective"
type=PATH msg=audit(1710000003.001:2): item=0 name="/bin" \
nametype=PARENT${sep}OUID="owner"
type=DAEMON_END msg=audit(1710000006.001:3): op=terminate auid=0 uid=0 \
ses=1 pid=12 res=success
type=SYSCALL msg=audit(1710000009.001:4): arch=c000003e syscall=43 success=yes \
exit=0 a0=3 a1=0 ppid=10 pid=13 auid=4225 uid=4225 euid=4225 comm="test" \
key=(null)${sep}SYSCALL=connect AUID="other" UID="remote" EUID="root"
EOF

# Name filters must use the matching record and field, then fall back to
# the local account for the raw event.
output=$("$ausearch" -if "$input" --loginuid root --raw)
echo "$output" | grep -q ':1)'
echo "$output" | grep -q ':3)'
if echo "$output" | grep -q ':2)'; then
	echo "matched a different field as the login uid" >&2
	exit 1
fi
output=$("$ausearch" -if "$input" --uid root -i)
echo "$output" | grep -q 'type=SYSCALL .*auid=login uid=root euid=effective'
echo "$output" | grep -q 'type=CONFIG_CHANGE .*auid=admin'
echo "$output" | grep -q ':3)'
if echo "$output" | grep -q ':1)'; then
	echo "matched the local uid instead of the recorded name" >&2
	exit 1
fi
output=$("$ausearch" -if "$input" --uid-effective root --raw)
echo "$output" | grep -q ':4)'
