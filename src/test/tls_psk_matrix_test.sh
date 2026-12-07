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
# Cases with TLS_TEST_LEGACY_ORDER set drive the sender with its
# hash-directed ordering disabled, standing in for a client running
# an older audit release, so the collector's binder-hash
# enforcement stays covered against that sender shape even though
# both test endpoints are fixed.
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

# 256-bit PSKs as hex; read from urandom to avoid depending on the
# openssl CLI being present in minimal test environments.  A second,
# different key drives the negative-control case.
PSK_HEX=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
if [ ${#PSK_HEX} != 64 ]; then
	echo "tls_psk_matrix: PSK generation failed"
	exit 1
fi
printf '%s\n' "$PSK_HEX" > "$TMPDIR/test.psk"
PSK2_HEX=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf '%s\n' "$PSK2_HEX" > "$TMPDIR/wrong.psk"
# Two more distinct keys for the tls_allowed_clients per-identity
# cases; production enforces root-owned mode 0400 key files and the
# loader rejects identical key material across entries.
PSK3_HEX=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
PSK4_HEX=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf '%s\n' "$PSK3_HEX" > "$TMPDIR/host-a.key"
printf '%s\n' "$PSK4_HEX" > "$TMPDIR/host-b.key"
chmod 0400 "$TMPDIR/test.psk" "$TMPDIR/wrong.psk" \
	"$TMPDIR/host-a.key" "$TMPDIR/host-b.key" || exit 1
cat > "$TMPDIR/acl_one.key" <<EOFACL
# identity   status    notes
matrix-test  enabled   key=$TMPDIR/host-a.key
EOFACL
cat > "$TMPDIR/acl_hash384.key" <<EOFACL
# identity   status    key file                  binder hash
matrix-test  enabled   key=$TMPDIR/host-b.key hash=sha384
EOFACL
chmod 0644 "$TMPDIR/acl_one.key" "$TMPDIR/acl_hash384.key" || exit 1
IDENTITY=matrix-test

passed=0
failed=0
skipped=0

# run_case NAME C_PROFILE C_CIPHER C_GROUP S_PROFILE S_CIPHER S_GROUP EXPECT [S_PSK] [LEGACY] [EXP_CIPHER] [EXP_GROUP] [EXP_MSG] [EXP_CIPHERS] [C_PSK_HASH] [C_ACL] [S_PSK_HASH] [SKIPFALLBACK]
# EXPECT is ok or fail; S_PSK defaults to the shared PSK (pass ""
# explicitly when using LEGACY); LEGACY=1 drives the sender with its
# hash-directed filtering disabled (an older sender filtering
# nothing); SKIPFALLBACK skips the case when
# either endpoint reports "GROUPS fallback" (for staged-transition
# cases whose expectation depends on the profile's own PQC groups
# being offered, which pre-PQC builds cannot).  Optional per-case
# expectations:

# EXP_CIPHER is the negotiated cipher name an ok case must land
# ("-" disables the check); EXP_GROUP the negotiated key exchange
# group ("-" falls back to the hybrid-first rule that guards silent
# PQC fallback; "unknown" on the wire downgrades the case to a skip,
# for builds that cannot name groups); EXP_MSG is a string a failing
# handshake must leave in the collector log (the application-visible
# rejection reason; never an OpenSSL error string or alert number,
# those differ between OpenSSL versions); EXP_CIPHERS is the
# effective TLS 1.3 ciphersuite list, in order, that the collector
# context must report.  Either endpoint exiting 77 (requested groups
# unavailable on this build) skips the case.
run_case()
{
	local name="$1" cprof="$2" cciph="$3" cgrp="$4"
	local sprof="$5" sciph="$6" sgrp="$7" expect="$8"
	local spsk="${9:-$TMPDIR/test.psk}" legacy="${10:-}"
	local expciph="${11:--}" expgroup="${12:--}"
	local expmsg="${13:-}" expciphers="${14:--}"
	local cphash="${15:--}" cacl="${16:--}" sphash="${17:--}"
	local skipfallback="${18:-}"
	local cpid crc src

	"$COLLECTOR" "$cprof" "$cciph" "$cgrp" "$TMPDIR/test.psk" \
		"$IDENTITY" 0 "$cphash" "$cacl" \
		>"$TMPDIR/collector.log" 2>&1 &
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
		kill "$cpid" 2>/dev/null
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

	if [ -n "$legacy" ]; then
		TLS_TEST_LEGACY_ORDER=1 timeout 30 "$SENDER" "$sprof" \
			"$sciph" "$sgrp" "$spsk" "$IDENTITY" "$port" \
			"$sphash" >"$TMPDIR/sender.log" 2>&1
	else
		timeout 30 "$SENDER" "$sprof" "$sciph" "$sgrp" "$spsk" \
			"$IDENTITY" "$port" "$sphash" >"$TMPDIR/sender.log" 2>&1
	fi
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

	if [ -n "$skipfallback" ] &&
	   { grep -q "^GROUPS fallback" "$TMPDIR/collector.log" ||
	     grep -q "^GROUPS fallback" "$TMPDIR/sender.log"; }; then
		echo "SKIP $name (key exchange fallback applied)"
		skipped=$((skipped + 1))
		return
	fi

	if [ "$expect" = ok ]; then
		if [ "$src" = 0 ] && [ "$crc" = 0 ]; then
			# An explicit EXP_GROUP names the expected group.  When
			# absent, the hybrid-first rule applies: profiles that
			# lead with PQC hybrids must actually negotiate one --
			# an enabled option can fall back silently when a peer
			# does not support it.  A hybrid is required only when
			# the profile's own groups installed; on builds where
			# the classical fallback fired, a classical group is
			# the expected outcome.
			if [ "$expgroup" != "-" ]; then
				local grp
				grp=$(sed -n 's/^GROUP //p' \
					"$TMPDIR/collector.log")
				if [ "$grp" = unknown ]; then
					echo "SKIP $name (build cannot name groups)"
					skipped=$((skipped + 1))
					return
				fi
				# EXP_GROUP may list alternative names
				# ("P-384|secp384r1"): OpenSSL releases
				# render the same group differently.
				# Compare each alternative separately;
				# tr sets mixing [:class:] with
				# literals corrupt the mapping.
				local grpl altgrp grpok=0
				grpl=$(printf '%s' "$grp" | \
					tr '[:upper:]' '[:lower:]')
				for altgrp in $(printf '%s' "$expgroup" | \
						tr '|' ' '); do
					if [ "$grpl" = "$(printf '%s' \
						"$altgrp" | \
						tr '[:upper:]' \
						'[:lower:]')" ]; then
						grpok=1
						break
					fi
				done
				if [ "$grpok" != 1 ]; then
					echo "FAIL $name: negotiated group '$grp', expected '$expgroup'"
					failed=$((failed + 1))
					return
				fi
			elif [ "$cprof" != system ] && [ "$cgrp" = "-" ] &&
			   ! grep -q "^GROUPS fallback" \
				"$TMPDIR/collector.log"; then
				local grp
				grp=$(sed -n 's/^GROUP //p' \
					"$TMPDIR/collector.log")
				# unknown: the build cannot name groups
				# (or the handshake reported none)
				case "$grp" in
				*MLKEM*|unknown) ;;
				*) echo "FAIL $name: negotiated classical group '$grp'"
					failed=$((failed + 1))
					return ;;
				esac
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

# SHA-384-only senders: the session follows the pending cipher for
# the entire offer (regression coverage for pending derivation), so
# the collector must be bound to SHA-384 for them to connect at all.
run_case sender-sha384-only compatible - - compatible \
	"TLS_AES_256_GCM_SHA384" - ok "" "" - - "" - sha384 - sha384
run_case sender-sha384-only-system system - - compatible \
	"TLS_AES_256_GCM_SHA384" - ok "" "" - - "" - sha384 - sha384
run_case sender-sha384-only-pqc pqc - - compatible \
	"TLS_AES_256_GCM_SHA384" - ok "" "" - - "" - sha384 - sha384

# The reviewer-required regression: a PSK bound to SHA-384 on both
# ends actually negotiates TLS_AES_256_GCM_SHA384.  OpenSSL fixes
# the negotiated cipher from the sender's offer before the server
# parses the PSK extension, so the SHA-384-bound sender leads with
# a SHA-384 suite; the ok-gate plus the SHA-384 cipher pin holds
# both endpoints to the bound digest.  (Offer-side steering -- a
# reordered multi-suite offer -- is pinned by sender-sha384-first:
# without the partition its SHA-384-leading multi-suite offer
# would trip the sender binary's offer self-check; with it,
# the offer leads SHA-256 and the check passes.  The SHA-384-
# bound sender side is single-suite in every case here, and the
# the filter helper itself has no direct unit test.)
run_case binder-384-both-sha256-led-list compatible \
	"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384" - compatible \
	"TLS_AES_256_GCM_SHA384" - ok "" "" TLS_AES_256_GCM_SHA384 - "" - sha384 - sha384
run_case binder-384-both-sha384-led-list compatible \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - compatible \
	"TLS_AES_256_GCM_SHA384" - ok "" "" TLS_AES_256_GCM_SHA384 - "" - sha384 - sha384

# With the sender's hash-directed filtering added in this commit
# (SHA-256-bound by default), a SHA-384-first configured offer
# leads with a SHA-256 suite whose
# digest matches the SHA-256 binder and the SHA-256 bound hash, so
# these pairs complete again (the bare collector-side enforcement
# tree rejects them, which is what the previous commit's copy of
# these expectations pinned; their restoration here is this
# commit's regression coverage).
run_case system-system system - - system - - ok
run_case sender-sha384-first compatible - - compatible \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - ok "" "" TLS_AES_128_GCM_SHA256
run_case sender-sha384-first-system system - - system \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - ok "" "" TLS_AES_128_GCM_SHA256
run_case collector-sha384-first-override-sha384-first-sender compatible \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - compatible \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - ok "" "" TLS_AES_128_GCM_SHA256

# Binder-hash enforcement against offers the sender ordering
# cannot rescue: a SHA-384-bound identity rejects the SHA-256
# leading default offer, and a bound hash with no matching suite
# configured rejects before any handshake can offer one.
run_case enforcement-mixed-hash compatible - - compatible - - fail "" "" - - psk-hash-mismatch "" sha384
run_case enforcement-no-sha384-suite compatible "TLS_AES_128_GCM_SHA256" - compatible - - fail "" "" - - psk-hash-mismatch "" sha384

# The configured cipher order is honored exactly as written: with
# no server preference the offer rules, a SHA-384-first collector
# override negotiates the sender's offered SHA-256 suite, and the
# effective list the context reports matches the override byte for
# byte.
run_case collector-sha384-first-override compatible \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - compatible - - ok "" "" TLS_AES_128_GCM_SHA256 - "" "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"

# tls_allowed_clients per-identity keys, with the binder hash bound
# per identity: a hash=sha384 entry negotiates the SHA-384 suite for
# a SHA-384-leading sender, and rejects a SHA-256-default sender
# with the reason in the log.  A plain key= entry (no hash=) keeps
# the SHA-256 default.
run_case acl-per-identity-key compatible - - compatible - - ok "$TMPDIR/host-a.key" "" - - "" - - "$TMPDIR/acl_one.key"
run_case acl-per-identity-hash384 compatible - - compatible \
	"TLS_AES_256_GCM_SHA384" - ok "$TMPDIR/host-b.key" "" TLS_AES_256_GCM_SHA384 - "" - - "$TMPDIR/acl_hash384.key" sha384
run_case acl-per-identity-hash384-mismatch compatible - - compatible - - fail "$TMPDIR/host-b.key" "" - - psk-hash-mismatch - - "$TMPDIR/acl_hash384.key"

# Legacy senders: TLS_TEST_LEGACY_ORDER undoes the sender's
# hash-directed ordering (the configured list re-applied verbatim),
# standing in for an older sender that steers nothing.  Where that
# leaves a SHA-384-led offer (explicit overrides, or a SHA-384-first
# system policy), the binder-hash enforcement rejects it against the
# SHA-256-bound identity with the reason in the log -- a stable,
# greppable rejection instead of the library's silent,
# version-dependent PSK drop.  Where the order already leads
# SHA-256, the older sender shape connects unchanged, which is what
# the documented migration relies on.
run_case legacy-compatible-default compatible - - compatible - - ok "" 1 TLS_AES_128_GCM_SHA256
run_case legacy-system-system system - - system \
	"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256" - fail "" 1 - - psk-hash-mismatch
run_case legacy-sha384-first compatible - - compatible \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - fail "" 1 - - psk-hash-mismatch
run_case legacy-sha384-first-system system - - system \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - fail "" 1 - - psk-hash-mismatch
run_case legacy-collector-sha384-first-override compatible \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - compatible - - ok "" 1 TLS_AES_128_GCM_SHA256
# Staged X25519 -> P-384 transition.  The compatible profile no
# longer offers bare X25519 once its PQC groups install, so a new
# endpoint and a pre-upgrade peer share no group unless the older
# endpoint stages tls_key_exchange = X25519:secp384r1 first.  Each
# upgrade order negotiates P-384 (t1, t2); the unstaged pair cannot
# connect (t3); and a staged endpoint keeps serving upgrades-era
# peers over X25519 (t5), the half the documented migration
# sequence depends on.  Cases whose expected group depends on the
# profile's own groups SKIPFALLBACK, because pre-PQC builds fall
# back to classical lists and invert those expectations.
run_case t1-staged-sender-new-collector compatible - - compatible - X25519:secp384r1 ok "" "" - "P-384|secp384r1" "" - - - - 1
run_case t2-new-sender-staged-collector compatible - X25519:secp384r1 compatible - - ok "" "" - "P-384|secp384r1" "" - - - - 1
run_case t3-unstaged-old-peer-compatible compatible - - compatible - X25519 fail "" "" - - "" - - - - 1
run_case t5-staged-collector-old-peer-x25519 compatible - X25519:secp384r1 compatible - X25519 ok "" "" - X25519 "" - - - -

# ServerPreference regression: a collector that negotiates in its
# own configured order (sha384-first override) with a SHA-256-bound
# identity must still complete against a SHA-256-default sender,
# because the sender only offers suites hashing its bound hash --
# the collector's server preference cannot find a mismatching
# suite to pick. The cacl slot carries the srvpref flag.
run_case srvpref-sha384-first compatible \
	"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" - compatible - - ok "" "" TLS_AES_128_GCM_SHA256 - "" - sha256 srvpref

# Negative control: a different PSK must be rejected, so a passing
# matrix cannot be passing vacuously.
run_case wrong-psk compatible - - compatible - - fail "$TMPDIR/wrong.psk"


echo "tls_psk_matrix: $passed passed, $failed failed, $skipped skipped"
if [ "$failed" != 0 ]; then
	exit 1
fi
if [ "$skipped" != 0 ] && [ "$passed" = 0 ]; then
	exit 77
fi
exit 0
