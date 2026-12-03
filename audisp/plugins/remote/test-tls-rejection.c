/* test-tls-rejection.c -- exercise the remote client's TLS auth gate */
/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <assert.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static int observed_session_reuse = -1;

/* Record the production authentication check without changing its result.
 * SSL is the completed client session; return OpenSSL's session result. */
static int record_session_reuse(const SSL *ssl)
{
	observed_session_reuse = SSL_session_reused(ssl);
	return observed_session_reuse;
}

/* Use the production tls_connect() and PSK callback in this test. */
#define SSL_session_reused record_session_reuse
#define main audisp_remote_main
#include "audisp-remote.c"
#undef main
#undef SSL_session_reused

struct collector {
	SSL_CTX *ctx;
	int fd;
	int handshake_ok;
};

/* Install an ephemeral certificate for a collector with no PSK callback.
 * Return 0 on success or -1 if OpenSSL cannot prepare the test context. */
static int configure_certificate(SSL_CTX *ctx)
{
	EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048);
	X509 *cert = X509_new();
	X509_NAME *name = X509_NAME_new();
	int rc = -1;

	if (key == NULL || cert == NULL || name == NULL)
		goto out;
	if (!X509_set_version(cert, 2) ||
	    !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) ||
	    !X509_gmtime_adj(X509_getm_notBefore(cert), -60) ||
	    !X509_gmtime_adj(X509_getm_notAfter(cert), 3600) ||
	    !X509_set_pubkey(cert, key))
		goto out;
	/* OpenSSL 4 exposes the certificate's name as const. */
	if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
				(unsigned char *)"test-collector", -1, -1, 0) ||
	    !X509_set_subject_name(cert, name) ||
	    !X509_set_issuer_name(cert, name) ||
	    !X509_sign(cert, key, EVP_sha256()) ||
	    !SSL_CTX_use_certificate(ctx, cert) ||
	    !SSL_CTX_use_PrivateKey(ctx, key))
		goto out;
	rc = 0;
out:
	X509_NAME_free(name);
	X509_free(cert);
	EVP_PKEY_free(key);
	return rc;
}

/* Complete the collector side of a TLS 1.3 certificate handshake.
 * ARG points to the collector state; return NULL after recording success. */
static void *collector_handshake(void *arg)
{
	struct collector *server = arg;
	SSL *ssl = SSL_new(server->ctx);
	char byte;
	int rc;

	assert(ssl != NULL);
	assert(SSL_set_fd(ssl, server->fd) == 1);
	server->handshake_ok = SSL_accept(ssl) == 1;
	if (server->handshake_ok) {
		/* Keep the peer open until the client rejects certificate auth. */
		rc = SSL_read(ssl, &byte, 1);
		assert(rc <= 0);
		assert(SSL_get_error(ssl, rc) == SSL_ERROR_ZERO_RETURN);
		assert(SSL_shutdown(ssl) == 1);
	}
	SSL_free(ssl);
	close(server->fd);
	return NULL;
}

/* A certificate-only collector can finish TLS, but tls_connect() must
 * reject it before reporting an authenticated remote connection. */
int main(void)
{
	struct collector server = { 0 };
	pthread_t thread;
	int fds[2];

	server.ctx = SSL_CTX_new(TLS_server_method());
	assert(server.ctx != NULL);
	assert(SSL_CTX_set_min_proto_version(server.ctx,
					      TLS1_3_VERSION) == 1);
	assert(configure_certificate(server.ctx) == 0);

	tls_ctx = SSL_CTX_new(TLS_client_method());
	assert(tls_ctx != NULL);
	assert(SSL_CTX_set_min_proto_version(tls_ctx,
					      TLS1_3_VERSION) == 1);
	SSL_CTX_set_session_cache_mode(tls_ctx, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_options(tls_ctx, SSL_OP_NO_TICKET);
	SSL_CTX_set_verify(tls_ctx, SSL_VERIFY_NONE, NULL);
	SSL_CTX_set_psk_use_session_callback(tls_ctx,
						tls_psk_use_session_cb);
	psk_key = OPENSSL_malloc(32);
	assert(psk_key != NULL);
	memset(psk_key, 0x42, 32);
	psk_key_len = 32;
	strcpy(psk_identity_buf, "test-client");
	config.remote_server = "certificate-only-test";
	config.max_time_per_record = 2;
	config.tls_crypto_profile = TLS_PROFILE_COMPATIBLE;

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	sock = fds[0];
	server.fd = fds[1];
	assert(pthread_create(&thread, NULL, collector_handshake,
			      &server) == 0);
	assert(tls_connect() == -1);
	assert(tls_ssl == NULL);
	assert(observed_session_reuse == 0);
	assert(pthread_join(thread, NULL) == 0);
	assert(server.handshake_ok == 1);
	close(sock);
	sock = -1;
	destroy_tls_context();
	SSL_CTX_free(server.ctx);
	return 0;
}
