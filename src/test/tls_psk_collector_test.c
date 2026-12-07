/* tls_psk_collector_test.c -- drive the production TLS PSK collector */
/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Boots the real auditd-listen TLS server context (production PSK
 * find-session callback included) and answers exactly one TLS 1.3
 * handshake on a local socket.  The test matrix driver pairs this
 * program with tls-psk-sender-test so both endpoints of the audit
 * remote transport run production code.
 *
 * Usage: tls_psk_collector_test <profile> <cipher-override|-> \
 *           <group-override|-> <psk-file> <identity> <port> \
 *           [psk-hash] [acl-file|-]
 *
 * psk-hash (sha256 or sha384) sets the global tls_psk_hash
 * ("-" or absent = the SHA-256 default); acl-file points at a
 * tls_allowed_clients file for per-identity-key cases, or the
 * literal "srvpref" to run with SSL_OP_CIPHER_SERVER_PREFERENCE
 * ("-" = neither).
 *
 * Prints "PORT <n>" once listening (the actual port when <port> is 0).
 * Exit codes: 0 handshake completed, 1 handshake failed or context
 * setup failed, 77 requested key exchange groups unavailable
 * (caller should skip), 2 usage error.
 */

#include "config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/ssl.h>

#include "libaudit.h"
#include "auditd-event.h"
#include "auditd-config.h"
#include "common.h"
#include "autls.h"

/* Hooks exported by auditd-listen.c under AUDITD_LISTEN_TEST. */
extern int auditd_tls_test_init_server_context(struct daemon_conf *config);
extern SSL_CTX *auditd_tls_test_get_server_ctx(void);

/* Needed only for linking (daemon-side callers of the dispatcher). */
#ifdef HAVE_ATOMIC
ATOMIC_INT stop = 0;
#else
volatile ATOMIC_INT stop = 0;
#endif
void update_report_timer(unsigned int interval){}
int send_audit_event(int type, const char *str)
{
	return 0;
}
void distribute_event(struct auditd_event *e)
{
}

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
	fprintf(stderr, "collector: unknown profile '%s'\n", name);
	exit(2);
}

static int groups_fallback;

/*
 * groups_usable - check whether the requested or profile-default
 * key exchange groups can be installed by this build
 * @profile: TLS_PROFILE_* value
 * @override: group override string, or NULL
 *
 * Mirrors production: the profile's group list must install, except
 * that the compatible profile falls back to classical groups when
 * its list is unavailable (pre-3.5 OpenSSL without the hybrids),
 * so the fallback lists count as usable too.  Sets groups_fallback
 * when the fallback branch is what succeeded, so the matrix driver
 * knows a classical negotiated group is expected.  Used to skip
 * rather than fail the matrix on builds lacking the requested
 * groups.
 * Returns 1 when usable, 0 otherwise.
 */
static int groups_usable(int profile, const char *override)
{
	const char *groups = override ? override :
		autls_profile_groups(profile);
	SSL_CTX *ctx;
	int ok = 1;

	groups_fallback = 0;
	if (groups == NULL)
		return 1;
	ctx = SSL_CTX_new(TLS_server_method());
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
	struct daemon_conf conf;
	struct sockaddr_in addr;
	socklen_t addrlen = sizeof(addr);
	const char *cipher_override, *group_override;
	SSL_CTX *ctx;
	SSL *ssl;
	int listen_fd, client_fd, port, profile;
	int srvpref = 0;
	int rc;

	if (argc != 7 && argc != 9) {
		fprintf(stderr, "usage: %s <profile> <cipher-override|-> "
			"<group-override|-> <psk-file> <identity> <port> "
			"[psk-hash] [acl-file|-]\n",
			argv[0]);
		return 2;
	}

	profile = parse_profile(argv[1]);
	cipher_override = strcmp(argv[2], "-") ? argv[2] : NULL;
	group_override = strcmp(argv[3], "-") ? argv[3] : NULL;
	port = atoi(argv[6]);

	/* The production callback logs rejections through audit_msg,
	 * which is silent by default; the matrix asserts those
	 * application-visible reasons, so put them on stderr. */
	_set_aumessage_mode(MSG_STDERR, DBG_NO);

	if (!groups_usable(profile, group_override)) {
		fprintf(stderr, "collector: profile '%s' groups "
			"unavailable\n", argv[1]);
		return SKIP_EXIT;
	}

	memset(&conf, 0, sizeof(conf));
	conf.tls_crypto_profile = profile;
	conf.tls_cipher_suites = cipher_override;
	conf.tls_key_exchange = group_override;
	conf.tls_psk_file = argv[4];
	conf.tls_psk_identity = argv[5];
	conf.tls_psk_hash = PSK_HASH_SHA256;
	conf.tls_allowed_clients = NULL;
	srvpref = (argc == 9 && strcmp(argv[8], "srvpref") == 0);
	if (argc == 9 && !srvpref) {
		if (strcasecmp(argv[7], "sha384") == 0)
			conf.tls_psk_hash = PSK_HASH_SHA384;
		else if (strcasecmp(argv[7], "sha256") != 0 &&
			 strcmp(argv[7], "-") != 0) {
			fprintf(stderr, "collector: bad psk-hash '%s'\n",
				argv[7]);
			return 2;
		}
		if (strcmp(argv[8], "-") != 0)
			conf.tls_allowed_clients = argv[8];
	}

	if (auditd_tls_test_init_server_context(&conf) != 0) {
		fprintf(stderr, "collector: TLS context init failed\n");
		return 1;
	}
	ctx = auditd_tls_test_get_server_ctx();
	if (ctx == NULL) {
		fprintf(stderr, "collector: no TLS context after init\n");
		return 1;
	}

	/* Regression-case option: negotiate in the collector's own
	 * configured order rather than client-offer order. */
	if (srvpref)
		SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);

	/* Report the effective TLS 1.3 ciphersuite list, in order: the
	 * matrix asserts the configuration's order survives untouched
	 * (r2).  Only TLS 1.3 suites are printed, colon-separated in
	 * context order, matching the tls_cipher_suites syntax. */
	{
		STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(ctx);
		char buf[512];
		size_t used = 0;
		int i;

		buf[0] = '\0';
		for (i = 0; ciphers != NULL &&
		       i < sk_SSL_CIPHER_num(ciphers); i++) {
			const SSL_CIPHER *c =
				sk_SSL_CIPHER_value(ciphers, i);
			const char *ver, *name;

			ver = SSL_CIPHER_get_version(c);
			if (ver == NULL || strcmp(ver, "TLSv1.3") != 0)
				continue;
			name = SSL_CIPHER_get_name(c);
			if (used > 0 && used + 1 < sizeof(buf))
				buf[used++] = ':';
			if (used + strlen(name) >= sizeof(buf))
				break;
			memcpy(buf + used, name, strlen(name));
			used += strlen(name);
		}
		buf[used] = '\0';
		printf("CIPHERS %s\n", buf);
	}

	listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	if (listen_fd < 0) {
		perror("collector: socket");
		return 1;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(port);
	if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("collector: bind");
		return 1;
	}
	if (listen(listen_fd, 1) < 0) {
		perror("collector: listen");
		return 1;
	}
	if (getsockname(listen_fd, (struct sockaddr *)&addr, &addrlen) == 0)
		printf("PORT %d\n", ntohs(addr.sin_port));
	else
		printf("PORT %d\n", port);
	if (groups_fallback)
		printf("GROUPS fallback\n");
	fflush(stdout);

	client_fd = accept(listen_fd, NULL, NULL);
	if (client_fd < 0) {
		perror("collector: accept");
		return 1;
	}

	ssl = SSL_new(ctx);
	if (ssl == NULL) {
		fprintf(stderr, "collector: SSL_new failed\n");
		return 1;
	}
	SSL_set_fd(ssl, client_fd);
	rc = SSL_accept(ssl);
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
	close(client_fd);
	close(listen_fd);
	return rc;
}
