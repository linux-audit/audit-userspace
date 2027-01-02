#!/bin/sh

# Verify that an empty passwd enumeration produces an empty report.
output=$(AULASTLOG_TEST_EMPTY_PASSWD=1 \
	./aulastlog_test --stdin </dev/null) || {
	echo "aulastlog failed with an empty passwd enumeration"
	exit 1
}

expected="Username         Port         From                       Latest"
if test "$output" != "$expected"; then
	echo "unexpected empty-passwd report: $output"
	exit 1
fi

event='type=USER_LOGIN msg=audit(1.000:1): pid=1 uid=0 auid=1234'
event="$event ses=1 hostname=? terminal=tty1 res=success"

# A lookup past an alias must leave the first entry as the UID match.
other='type=USER_LOGIN msg=audit(1.000:1): pid=2 uid=0 auid=42'
other="$other ses=2 hostname=? terminal=tty2 res=success"
logout='type=USER_LOGOUT msg=audit(2.000:2): pid=2 uid=0 auid=42 res=success'
again='type=USER_LOGIN msg=audit(3.000:3): pid=3 uid=0 auid=1234'
again="$again ses=3 hostname=? terminal=tty3 res=success"
output=$(printf '%s\n' "$other" "$logout" "$again" |
	./aulastlog_test --stdin) || exit 1
case "$output" in
	*"test-user"*"tty3"*"alias"*"**Never logged in**"*"another"*"tty2"*) ;;
	*)
		echo "unexpected account order or UID match: $output"
		exit 1
		;;
esac

# Verify that a missing timestamp does not update or crash on a matching user.
output=$(printf '%s\n' "$event" | AULASTLOG_TEST_NULL_TIMESTAMP=1 \
	./aulastlog_test --stdin --user test-user) || {
	echo "aulastlog failed with a NULL event timestamp"
	exit 1
}

case "$output" in
	*"test-user"*"**Never logged in**") ;;
	*)
		echo "unexpected null-timestamp report: $output"
		exit 1
		;;
esac

# Verify that an unrepresentable timestamp is reported without crashing.
output=$(printf '%s\n' "$event" | AULASTLOG_TEST_LOCALTIME_FAIL=1 \
	./aulastlog_test --stdin --user test-user) || {
	echo "aulastlog failed when localtime rejected a timestamp"
	exit 1
}

case "$output" in
	*"test-user"*' ?') ;;
	*)
		echo "unexpected localtime-failure report: $output"
		exit 1
		;;
esac
