#!/bin/sh
# Use names that disagree with local lookups, including for uid 0.
set -eu
export LC_ALL=C
ausearch=${AUSEARCH:-../ausearch}
aureport=${AUREPORT:-../aureport}
input=$(mktemp)
trap 'rm -f "$input"' EXIT
sep=$(printf '\035')

# Check the latest command output for pattern $1 and show it on failure.
expect_line()
{
	if ! printf '%s\n' "$output" | grep -q "$1"; then
		printf 'Missing pattern %s in\n%s\n' "$1" "$output" >&2
		exit 1
	fi
}

# Event 2 has raw s390 syscall 43 (times). On x86_64, 43 is accept.
# Only the recorded interpretations can produce x86_64 and sendto together.
cat > "$input" <<EOF
type=DAEMON_END msg=audit(1710000000.001:1): op=terminate auid=4225 uid=0 \
ses=3 pid=10 res=success${sep}AUID="root" UID="remote"
type=CONFIG_CHANGE msg=audit(1710000003.001:2): auid=0 ses=1 op=add_rule \
list=4 res=1${sep}AUID="admin"
type=SYSCALL msg=audit(1710000003.001:2): arch=00000016 syscall=43 success=yes \
exit=0 a0=3 a1=0 items=2 ppid=10 pid=11 auid=4225 uid=4225 euid=4225 \
comm="auditctl" exe="/usr/bin/auditctl" key=(null)${sep}ARCH=x86_64 \
SYSCALL=sendto AUID="login" UID="root" EUID="effective"
type=PATH msg=audit(1710000003.001:2): item=0 name="/bin" ouid=4225 \
nametype=PARENT${sep}OUID="owner"
type=PATH msg=audit(1710000003.001:2): item=1 name="/bin/tool" ouid=4225 \
nametype=NORMAL${sep}OUID="owner"
type=DAEMON_END msg=audit(1710000006.001:3): op=terminate auid=0 uid=0 \
ses=1 pid=12 res=success
type=SYSCALL msg=audit(1710000009.001:4): arch=c000003e syscall=43 success=yes \
exit=0 a0=3 a1=0 ppid=10 pid=13 auid=4225 uid=4225 euid=4225 comm="test" \
exe="/bin/test" key=(null)${sep}SYSCALL=connect AUID="123other" UID="remote" \
EUID="root"
type=CONFIG_CHANGE msg=audit(1710000009.001:4): auid=0 ses=1 op=add_rule \
list=4 res=1${sep}AUID="admin"
type=DAEMON_END msg=audit(1710000012.001:5): op=terminate auid=-1 uid=-1 \
ses=-1 pid=14 res=success${sep}AUID="recorded" UID="unset"
type=DAEMON_END msg=audit(1710000015.001:6): op=terminate auid=-1 uid=-1 \
ses=-1 pid=15 res=success
EOF

# Name filters must use the matching record and field, then fall back to
# the local account for the raw event.
output=$("$ausearch" -if "$input" --loginuid root --raw)
expect_line ':1)'
expect_line ':3)'
if echo "$output" | grep -q ':2)'; then
	echo "matched a different field as the login uid" >&2
	exit 1
fi
output=$("$ausearch" -if "$input" --uid root -i)
expect_line 'type=SYSCALL .*:2) .*arch=x86_64 syscall=sendto '
expect_line 'type=SYSCALL .*auid=login uid=root euid=effective'
expect_line 'type=CONFIG_CHANGE .*auid=admin'
expect_line ':3)'
if echo "$output" | grep -q ':1)'; then
	echo "matched the local uid instead of the recorded name" >&2
	exit 1
fi
output=$("$ausearch" -if "$input" --uid-effective root --raw)
expect_line ':4)'

# The syscall supplies the login uid in either record order. A raw event
# must not inherit the preceding names, even for the special unset uid.
output=$("$aureport" -if "$input" -i --event)
expect_line ' 1 DAEMON_END root yes$'
expect_line ' 2 CONFIG_CHANGE login yes$'
expect_line ' 3 DAEMON_END root yes$'
expect_line ' 4 SYSCALL 123other yes$'
expect_line ' 5 DAEMON_END recorded yes$'
expect_line ' 6 DAEMON_END unset yes$'
# The file report must pair the child path with the task's login name.
# Its owner has the same numeric ID but a different recorded name.
output=$("$aureport" -if "$input" -i --file)
expect_line ' /bin/tool sendto yes /usr/bin/auditctl login 2$'
output=$("$aureport" -if "$input" -i --syscall)
expect_line ' sendto 11 auditctl login 2$'
expect_line ' connect 13 test 123other 4$'
output=$("$aureport" -if "$input" --syscall)
expect_line ' 43 11 auditctl 4225 2$'
expect_line ' 43 13 test 4225 4$'
output=$("$aureport" -if "$input" -i --syscall --summary)
expect_line '^1  sendto$'
expect_line '^1  connect$'
output=$("$aureport" -if "$input" -i --user --summary)
expect_line '^1  login$'
expect_line '^1  123other$'

# Without an account name the authentication report uses UID, even
# when the same numeric ID has a different AUID interpretation.
cat > "$input" <<EOF
type=USER_AUTH msg=audit(1710000018.001:7): pid=1 uid=4225 auid=4225 ses=1 \
msg='op=login exe="/bin/test" hostname=test addr=127.0.0.1 terminal=tty1 \
res=failed'${sep}AUID="login" UID="real"
EOF
output=$("$aureport" -if "$input" -i --auth)
expect_line ' real test tty1 /bin/test no 7$'
