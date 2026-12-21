#!/bin/sh
# aureport -i has to print the account names an ENRICHED log carries
# rather than look the ids up on this machine, where they may not exist.
# The fixture gives auid and uid different names; the file report shows
# the auid.

aureport=${AUREPORT:-../aureport}
input=${srcdir:-.}/aureport_enriched.log

if test ! -x "$aureport"; then
	echo "$aureport must be built before running this test" >&2
	exit 1
fi

output=$("$aureport" --input "$input" -f -i 2>/dev/null) || {
	echo "aureport rejected the enriched fixture" >&2
	exit 1
}

case "$output" in
	*'/srv/data/f1 execve yes /usr/bin/cat enriched-user 1002'*) ;;
	*)
		echo "aureport -f -i did not print the enriched auid:" >&2
		echo "$output" >&2
		exit 1
		;;
esac
