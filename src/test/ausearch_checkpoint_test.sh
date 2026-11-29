#!/bin/sh
# Check checkpoint replacement and failure reporting through the command.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
input=$dir/events
state=$dir/checkpoint
ausearch=${AUSEARCH:-../ausearch}

echo 'type=USER_LOGIN msg=audit(1700000001.001:1): pid=1 res=success' > "$input"
"$ausearch" --input "$input" --checkpoint "$state" > /dev/null
chmod 640 "$state"
ln -s checkpoint "$dir/link"
if command -v setfacl >/dev/null && command -v getfacl >/dev/null &&
   setfacl -m "u:$(id -u):r--" "$state" 2>/dev/null; then
	getfacl -cn "$state" > "$dir/acl"
fi
cp "$state" "$dir/before"
echo 'type=USER_LOGIN msg=audit(1700000002.001:2): pid=2 res=success' >> "$input"

# Force the data write to fail after the new log event has been read.
rc=0
(trap '' XFSZ
 ulimit -f 0
 exec "$ausearch" --input "$input" --checkpoint "$dir/link"
) > /dev/null 2>&1 || rc=$?
test "$rc" -eq 11
cmp "$state" "$dir/before"

"$ausearch" --input "$input" --checkpoint "$dir/link" > /dev/null
test -L "$dir/link"
grep -q '1700000002.001:2 ' "$state"
test "$(stat -c %a "$state")" = 640
if test -f "$dir/acl"; then
	getfacl -cn "$state" > "$dir/after"
	cmp "$dir/acl" "$dir/after"
fi
