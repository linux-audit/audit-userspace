/* tls-psk-sender-test.c -- drive the production TLS PSK sender */
/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Compiles the real audisp-remote TLS client (production PSK
 * use-session callback and context setup included) and performs
 * exactly one TLS 1.3 handshake against tls_psk_collector_test.
 *
 * Usage: tls-psk-sender-test <profile> <cipher-override|-> \
 *           <group-override|-> <psk-file> <identity> <port>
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
					"secp256r1:X25519") == 1 ||
			    SSL_CTX_set1_groups_list(ctx,
					"secp256r1") == 1)
				ok = 1;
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

	if (argc != 7) {
		fprintf(stderr, "usage: %s <profile> <cipher-override|-> "
			"<group-override|-> <psk-file> <identity> <port>\n",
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

	if (init_tls_context() != 0) {
		fprintf(stderr, "sender: TLS context init failed\n");
		return 1;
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
