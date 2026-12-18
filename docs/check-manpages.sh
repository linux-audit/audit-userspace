#!/bin/sh
#
# Check every manual page source in the repository with groff warnings enabled.
# man exits successfully for formatter warnings, so stderr is treated as a
# test failure.

set -u

: "${MAN:=man}"
: "${top_srcdir:=${top_builddir:-..}}"
: "${top_builddir:=$top_srcdir}"

if ! command -v "$MAN" >/dev/null 2>&1; then
	echo "SKIP: man command not found"
	exit 77
fi

if command -v locale >/dev/null 2>&1; then
	if ! LC_ALL=C.UTF-8 locale charmap >/dev/null 2>&1; then
		echo "SKIP: C.UTF-8 locale not available"
		exit 77
	fi
fi

if ! "$MAN" --help 2>&1 | grep -- "--warnings" >/dev/null 2>&1; then
	echo "SKIP: man command does not support --warnings"
	exit 77
fi

failed=0
found=0
temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/audit-manpages.XXXXXX") || exit 1
trap 'rm -rf "$temp_dir"' EXIT HUP INT TERM
page_list=$temp_dir/pages
manpath=$temp_dir/manpath
mkdir "$manpath" || exit 1

find "$top_srcdir" \
	-type d \( -name .git -o -name .libs -o -name autom4te.cache -o -name .pc \) \
	-prune -o -type f -name '*.[1-9]' -print > "$page_list" || exit 1
if test "$top_builddir" != "$top_srcdir"; then
	find "$top_builddir" \
		-type d \( -name .git -o -name .libs -o -name autom4te.cache \) \
		-prune -o -type f -name '*.[1-9]' -print \
		>> "$page_list" || exit 1
fi
sort -u "$page_list" -o "$page_list" || exit 1
working_dir=$(pwd -P) || exit 1

# The sources are not under manN directories, where .so manN/name.N looks.
# Expose each page under its section so man -l can resolve includes.
while IFS= read -r page; do
	name=${page##*/}
	section=${name##*.}
	mkdir -p "$manpath/man$section" || exit 1
	case $page in
		/*) target=$page ;;
		*) target=$working_dir/$page ;;
	esac
	if test ! -e "$manpath/man$section/$name"; then
		ln -s "$target" "$manpath/man$section/$name" || exit 1
	fi
done < "$page_list"

while IFS= read -r page; do
	found=1

	output=$(
		LC_ALL=C.UTF-8 MANROFFSEQ='' MANWIDTH=80 MANPATH="$manpath" \
			"$MAN" --warnings -E UTF-8 -l -Tutf8 -Z "$page" \
			2>&1 >/dev/null
	)
	status=$?

	if test $status -ne 0 || test -n "$output"; then
		failed=1
		echo "$page:"
		if test -n "$output"; then
			printf '%s\n' "$output"
		fi
		if test $status -ne 0; then
			echo "man exited with status $status"
		fi
	fi
done < "$page_list"

if test $found -eq 0; then
	echo "No manual pages found"
	exit 1
fi

exit $failed
