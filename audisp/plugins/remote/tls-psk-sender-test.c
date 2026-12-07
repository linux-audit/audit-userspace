/* tls-psk-sender-test.c -- drive the production TLS PSK sender */
/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Compiles the real audisp-remote TLS client (production PSK
 * use-session callback and context setup included) and performs
 * exactly one TLS 1.3 handshake against tls_psk_collector_test.
 *
 * Usage: tls-psk-sender-test <profile> <cipher-override|-> \
 *           <group-override|-> <psk-file> <identity> <port> \
 *           [psk-hash]
 *
 * psk-hash (sha256 or sha384) sets the sender's tls_psk_hash
 * ("-" or absent = the SHA-256 default).
 *
 * Exit codes: 0 handshake completed, 1 handshake failed or context
 * setup failed, 77 requested key exchange groups unavailable
 * (caller should skip), 2 usage error.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>

/* Pull in the production client, keeping its main() out of the way. */
#define main audisp_remote_main
#include "audisp-remote.c"
#undef main

#define SKIP_EXIT 77

/*
 * parse_profile - map a profile name to the config enum value
 * @name: profile name (compatible, system, or pqc)
 *
 * Returns the TLS_PROFILE_* value; exits with status 2 on bad input.
 */
static int parse_profile(const char *name)
{
	if (strcmp(name, "compatible") == 0)
		return TLS_PROFILE_COMPATIBLE;
	if (strcmp(name, "system") == 0)
		return TLS_PROFILE_SYSTEM;
	if (strcmp(name, "pqc") == 0)
		return TLS_PROFILE_PQC;
	fprintf(stderr, "sender: unknown profile '%s'\n", name);
	exit(2);
}

/*
 * groups_usable - check whether the requested or profile-default
 * key exchange groups can be installed by this build
 * @profile: TLS_PROFILE_* value
 * @override: group override string, or NULL
 *
 * Mirrors production: the profile's group list must install, except
 * that the compatible profile falls back to classical groups when
 * its list is unavailable.  Used to skip rather than fail the
 * matrix on builds lacking the requested groups.
 * Returns 1 when usable, 0 otherwise.
 */
/* Set when the availability check succeeded only via the
 * production-compatible fallback lists, so the matrix driver can
 * distinguish "the profile's groups installed" from "this build is
 * pre-PQC and fell back", the same way the collector reports it. */
static int groups_fallback;

static int groups_usable(int profile, const char *override)
{
	const char *groups = override ? override :
		autls_profile_groups(profile);
	SSL_CTX *ctx;
	int ok = 1;

	if (groups == NULL)
		return 1;
	ctx = SSL_CTX_new(TLS_client_method());
	if (ctx == NULL)
		return 0;
	if (SSL_CTX_set1_groups_list(ctx, groups) != 1) {
		ok = 0;
		if (!override && profile == TLS_PROFILE_COMPATIBLE) {
			/* production fallback order */
			if (SSL_CTX_set1_groups_list(ctx,
					"X25519:secp384r1") == 1 ||
			    SSL_CTX_set1_groups_list(ctx,
					"secp384r1") == 1) {
				ok = 1;
				groups_fallback = 1;
			}
		}
	}
	SSL_CTX_free(ctx);
	return ok;
}

int main(int argc, char *argv[])
{
	struct sockaddr_in addr;
	const char *cipher_override, *group_override;
	SSL *ssl;
	int fd, port, profile;
	int rc;

	if (argc != 7 && argc != 8) {
		fprintf(stderr, "usage: %s <profile> <cipher-override|-> "
			"<group-override|-> <psk-file> <identity> <port> "
			"[psk-hash]\n",
			argv[0]);
		return 2;
	}

	profile = parse_profile(argv[1]);
	cipher_override = strcmp(argv[2], "-") ? argv[2] : NULL;
	group_override = strcmp(argv[3], "-") ? argv[3] : NULL;
	port = atoi(argv[6]);

	if (!groups_usable(profile, group_override)) {
		fprintf(stderr, "sender: profile '%s' groups unavailable\n",
			argv[1]);
		return SKIP_EXIT;
	}

	memset(&config, 0, sizeof(config));
	config.tls_crypto_profile = profile;
	config.tls_cipher_suites = cipher_override;
	config.tls_key_exchange = group_override;
	config.tls_psk_file = argv[4];
	config.tls_psk_identity = argv[5];
	config.tls_psk_hash = PSK_HASH_SHA256;
	if (argc == 8) {
		if (strcasecmp(argv[7], "sha384") == 0)
			config.tls_psk_hash = PSK_HASH_SHA384;
		else if (strcasecmp(argv[7], "sha256") != 0 &&
			 strcmp(argv[7], "-") != 0) {
			fprintf(stderr, "sender: bad psk-hash '%s'\n",
				argv[7]);
			return 2;
		}
	}

	if (init_tls_context() != 0) {
		fprintf(stderr, "sender: TLS context init failed\n");
		return 1;
	}

	if (groups_fallback)
		printf("GROUPS fallback\n");

	/* Test-only legacy-sender simulation: stand in for a client
	 * running an older audit release without hash-directed
	 * ordering, by re-applying the configured list verbatim and
	 * so undoing the bound-hash filter.  Pair with explicit
	 * cipher overrides to build older-Sender shapes. */
	if (getenv("TLS_TEST_LEGACY_ORDER") != NULL) {
		const char *orig = cipher_override ? cipher_override :
			autls_profile_ciphers(profile);

		/* The system profile's pre-filter order is the
		 * policy-default list, which cannot be reconstructed
		 * from the filtered context; the driver passes it
		 * as an explicit override for those cases instead. */
		if (orig == NULL) {
			fprintf(stderr, "sender: legacy simulation needs "
				"an explicit cipher override\n");
			return 2;
		}
		if (!SSL_CTX_set_ciphersuites(tls_ctx, orig)) {
			fprintf(stderr, "sender: legacy reorder failed\n");
			return 1;
		}
	}

	/* Partition predicate: whenever the configured list contains
	 * a suite hashing the bound binder hash, the offer must lead
	 * with one, so the negotiation that OpenSSL fixes from this
	 * ClientHello can pick a cipher the PSK binder can match. */
	{
		STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(tls_ctx);
		int i, n_tls13 = 0, match_present = 0, first_match = 0;

		for (i = 0; ciphers && i < sk_SSL_CIPHER_num(ciphers);
		     i++) {
			const SSL_CIPHER *c =
				sk_SSL_CIPHER_value(ciphers, i);
			const char *ver = SSL_CIPHER_get_version(c);
			int match;

			if (!ver || strcmp(ver, "TLSv1.3") != 0)
				continue;
			match = EVP_MD_type(
				SSL_CIPHER_get_handshake_digest(c))
				== EVP_MD_type(psk_bound_hash);
			if (n_tls13++ == 0)
				first_match = match;
			if (match)
				match_present = 1;
		}
		if (getenv("TLS_TEST_LEGACY_ORDER") != NULL) {
			/* legacy-sender simulation: order left as
			 * configured; self-check intentionally off */
		} else if (match_present && !first_match) {
			fprintf(stderr, "sender: first TLS 1.3 suite "
				"offered does not hash the bound PSK "
				"hash\n");
			return 1;
		}
	}

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("sender: socket");
		return 1;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(port);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("sender: connect");
		return 1;
	}

	ssl = SSL_new(tls_ctx);
	if (ssl == NULL) {
		fprintf(stderr, "sender: SSL_new failed\n");
		return 1;
	}
	SSL_set_fd(ssl, fd);
	rc = SSL_connect(ssl);
	if (rc == 1) {
		printf("HANDSHAKE OK %s\n",
		       SSL_CIPHER_get_name(SSL_get_current_cipher(ssl)));
#ifdef HAVE_SSL_GROUP_TO_NAME
		{
			const char *group = SSL_group_to_name(ssl,
					SSL_get_negotiated_group(ssl));

			if (group != NULL)
				printf("GROUP %s\n", group);
			else
				printf("GROUP unknown\n");
		}
#else
		printf("GROUP unknown\n");
#endif
		SSL_shutdown(ssl);
		rc = 0;
	} else {
		printf("HANDSHAKE FAIL\n");
		rc = 1;
	}
	SSL_free(ssl);
	close(fd);
	return rc;
}
