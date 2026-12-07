#!/bin/sh
# tls_psk_matrix_test.sh -- production-pair TLS PSK handshake matrix
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Drives the real auditd-listen collector context and the real
# audisp-remote client context against each other over a local
# socket, across crypto-profile and cipher-override combinations.
# Neither endpoint is a mock: the production PSK callbacks run on
# both sides, which is the only way to catch binder/cipher-order
# regressions (openssl s_server masks them: it registers the
# old-style PSK callback that activates OpenSSL's prefer_sha256
# mitigation).
#
# Requires root: the PSK file must be root-owned mode 0400, exactly
# as production enforces (autls_load_psk).  Skips otherwise.

set -u

COLLECTOR=./tls_psk_collector_test
SENDER=../../audisp/plugins/remote/tls-psk-sender-test

if [ "$(id -u)" != 0 ]; then
	echo "tls_psk_matrix: requires root (PSK file ownership rules); SKIP"
	exit 77
fi
if [ ! -x "$SENDER" ]; then
	echo "tls_psk_matrix: $SENDER missing; run make check from top level"
	exit 1
fi

TMPDIR=$(mktemp -d) || exit 1
trap 'rm -rf "$TMPDIR"' EXIT

# 256-bit PSK as hex; read from urandom to avoid depending on the
# openssl CLI being present in minimal test environments.
PSK_HEX=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
if [ ${#PSK_HEX} != 64 ]; then
	echo "tls_psk_matrix: PSK generation failed"
	exit 1
fi
printf '%s\n' "$PSK_HEX" > "$TMPDIR/test.psk"
chmod 0400 "$TMPDIR/test.psk" || exit 1
IDENTITY=matrix-test

passed=0
failed=0
skipped=0

# run_case NAME C_PROFILE C_CIPHER C_GROUP S_PROFILE S_CIPHER S_GROUP EXPECT [S_PSK] ... [EXP_CIPHER] [EXP_GROUP] [EXP_MSG] [EXP_CIPHERS]
# EXPECT is ok or fail; S_PSK defaults to the shared PSK.  Optional
# per-case expectations: EXP_CIPHER is the negotiated cipher name an
# ok case must land ("-" disables the check); EXP_GROUP the negotiated
# key exchange group ("-" disables the check; "unknown" on the wire
# downgrades the case to a skip, for builds that cannot name groups);
# EXP_MSG is a string a failing handshake must leave in the collector
# log (the application-visible rejection reason; never an OpenSSL
# error string or alert number, those differ between OpenSSL
# versions); EXP_CIPHERS is the effective TLS 1.3 ciphersuite list,
# in order, that the collector context must report.  Either endpoint
# exiting 77 (requested groups unavailable on this build) skips the
# case.  Later parameters may be interleaved by later commits; the
# case call sites name what they pass.
run_case()
{
	local name="$1" cprof="$2" cciph="$3" cgrp="$4"
	local sprof="$5" sciph="$6" sgrp="$7" expect="$8"
	local spsk="${9:-$TMPDIR/test.psk}"
	local expciph="${11:--}" expgroup="${12:--}"
	local expmsg="${13:-}" expciphers="${14:--}"
	local cpid crc src

	"$COLLECTOR" "$cprof" "$cciph" "$cgrp" "$TMPDIR/test.psk" \
		"$IDENTITY" 0 >"$TMPDIR/collector.log" 2>&1 &
	cpid=$!

	# Wait for the collector to report its listening port.
	local port=""
	for _ in $(seq 1 100); do
		port=$(sed -n 's/^PORT //p' "$TMPDIR/collector.log" 2>/dev/null)
		[ -n "$port" ] && break
		if ! kill -0 "$cpid" 2>/dev/null; then
			break
		fi
		sleep 0.1
	done
	if [ -z "$port" ]; then
		wait "$cpid"
		crc=$?
		if [ "$crc" = 77 ]; then
			echo "SKIP $name (key exchange groups unavailable)"
			skipped=$((skipped + 1))
			return
		fi
		echo "FAIL $name: collector never listened (exit $crc)"
		sed 's/^/    /' "$TMPDIR/collector.log"
		failed=$((failed + 1))
		return
	fi

	timeout 30 "$SENDER" "$sprof" "$sciph" "$sgrp" "$TMPDIR/test.psk" \
		"$IDENTITY" "$port" >"$TMPDIR/sender.log" 2>&1
	src=$?

	# The collector serves exactly one connection and exits; when
	# the sender gives up before connecting it never will, so bound
	# it instead of waiting forever.
	for _ in $(seq 1 50); do
		kill -0 "$cpid" 2>/dev/null || break
		sleep 0.1
	done
	kill "$cpid" 2>/dev/null
	wait "$cpid"
	crc=$?

	if [ "$src" = 77 ]; then
		echo "SKIP $name (key exchange groups unavailable)"
		skipped=$((skipped + 1))
		return
	fi

	if [ "$expect" = ok ]; then
		if [ "$src" = 0 ] && [ "$crc" = 0 ]; then
			if [ "$expgroup" != "-" ]; then
				local grp
				grp=$(sed -n 's/^GROUP //p' \
					"$TMPDIR/collector.log")
				if [ "$grp" = unknown ]; then
					echo "SKIP $name (build cannot name groups)"
					skipped=$((skipped + 1))
					return
				fi
				if [ "$(printf '%s' "$grp" | \
				    tr '[:upper:]' '[:lower:]')" != \
				    "$(printf '%s' "$expgroup" | \
				    tr '[:upper:]' '[:lower:]')" ]; then
					echo "FAIL $name: negotiated group '$grp', expected '$expgroup'"
					failed=$((failed + 1))
					return
				fi
			fi
			if [ "$expciphers" != "-" ]; then
				local ciphers
				ciphers=$(sed -n 's/^CIPHERS //p' \
					"$TMPDIR/collector.log")
				if [ "$ciphers" != "$expciphers" ]; then
					echo "FAIL $name: effective cipher list '$ciphers', expected '$expciphers'"
					failed=$((failed + 1))
					return
				fi
			fi
			if [ "$expciph" != "-" ]; then
				local ciph
				ciph=$(sed -n 's/^HANDSHAKE OK //p' \
					"$TMPDIR/collector.log")
				if [ "$ciph" != "$expciph" ]; then
					echo "FAIL $name: negotiated cipher '$ciph', expected '$expciph'"
					failed=$((failed + 1))
					return
				fi
			fi
			echo "PASS $name"
			passed=$((passed + 1))
		else
			echo "FAIL $name: expected ok, sender=$src collector=$crc"
			sed 's/^/    /' "$TMPDIR/sender.log"
			sed 's/^/    /' "$TMPDIR/collector.log"
			failed=$((failed + 1))
		fi
	else
		# A rejection must be a handshake failure, not a sender
		# that exited early for an unrelated reason.
		if [ "$src" != 0 ] &&
		   grep -q "HANDSHAKE FAIL" "$TMPDIR/sender.log"; then
			if [ -n "$expmsg" ]; then
				if ! grep -qF "$expmsg" \
					"$TMPDIR/collector.log"; then
					echo "FAIL $name: expected rejection reason '$expmsg' missing from collector log"
					sed 's/^/    /' "$TMPDIR/collector.log"
					failed=$((failed + 1))
					return
				fi
			fi
			echo "PASS $name (rejected as expected)"
			passed=$((passed + 1))
		else
			echo "FAIL $name: expected handshake failure, sender=$src"
			sed 's/^/    /' "$TMPDIR/sender.log"
			failed=$((failed + 1))
		fi
	fi
}

# Fixed pairs across profiles and cipher orders.
run_case compatible-default compatible - - compatible - - ok
run_case pqc-default pqc - - pqc - - ok
run_case sender-sha256-first compatible - - compatible \
	"TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256" - ok
run_case system-collector-compatible-sender system - - compatible - - ok
run_case sender-sha384-only compatible - - compatible \
	"TLS_AES_256_GCM_SHA384" - ok
run_case sender-sha384-only-system system - - compatible \
	"TLS_AES_256_GCM_SHA384" - ok
run_case sender-sha384-only-pqc pqc - - compatible \
	"TLS_AES_256_GCM_SHA384" - ok


echo "tls_psk_matrix: $passed passed, $failed failed, $skipped skipped"
if [ "$failed" != 0 ]; then
	exit 1
fi
if [ "$skipped" != 0 ] && [ "$passed" = 0 ]; then
	exit 77
fi
exit 0
