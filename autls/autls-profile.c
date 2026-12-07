/* autls-profile.c -- TLS profile and cipher classification
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "config.h"
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <openssl/ssl.h>
#include "autls.h"

/*
 * autls_is_pqc_group - check whether a TLS group name is post-quantum
 * @name: group name string from OpenSSL, may be NULL
 *
 * Returns 1 if @name contains a recognized PQC KEM identifier, 0 otherwise.
 * NULL input returns 0.
 */
int autls_is_pqc_group(const char *name)
{
	/* PQC group allowlist -- add new PQC KEM identifiers here
	 * as they are standardized by NIST */
	static const char * const patterns[] = {
		"MLKEM",
		NULL
	};
	int i;
	if (name == NULL)
		return 0;
	for (i = 0; patterns[i] != NULL; i++) {
		if (strstr(name, patterns[i]) != NULL)
			return 1;
	}
	return 0;
}

/*
 * Default TLS 1.3 ciphersuite string for compatible and PQC profiles.
 * SHA-256 ciphers lead because RFC 9846 s4.3.11 defaults external
 * PSK binders to SHA-256 when no hash was specified at PSK creation
 * (SHA-384 is the allowed alternative); the send side's
 * the sender's hash-directed filter trims to the bound hash.

 */
#define AUTLS_DEFAULT_CIPHERS \
	"TLS_AES_128_GCM_SHA256:" \
	"TLS_CHACHA20_POLY1305_SHA256:" \
	"TLS_AES_256_GCM_SHA384"

/* Compatible key exchange groups -- PQC hybrids with a classical
 * fallback.  The classical fallback is P-384 rather than X25519
 * because X25519 is not available under the FIPS provider's
 * property query, and SSL_CTX_set1_groups_list rejects the whole
 * list when any group is missing; P-384 also matches the interim
 * classical choice in current migration guidance. */
#define AUTLS_COMPATIBLE_GROUPS	"X25519MLKEM768:SecP256r1MLKEM768:secp384r1"

/* PQC-only hybrid groups -- no classical fallback, no pure ML-KEM */
#define AUTLS_PQC_GROUPS \
	"X25519MLKEM768:" \
	"SecP256r1MLKEM768:" \
	"SecP384r1MLKEM1024"

/*
 * autls_profile_ciphers - return the ciphersuite string for a profile
 * @profile: one of AUTLS_PROFILE_COMPATIBLE, AUTLS_PROFILE_SYSTEM,
 *           AUTLS_PROFILE_PQC
 *
 * COMPATIBLE and PQC return the default TLS 1.3 ciphersuites.
 * SYSTEM returns NULL (defer to system crypto policy).
 */
const char *autls_profile_ciphers(int profile)
{
	switch (profile) {
	case AUTLS_PROFILE_COMPATIBLE:
	case AUTLS_PROFILE_PQC:
		return AUTLS_DEFAULT_CIPHERS;
	case AUTLS_PROFILE_SYSTEM:
		return NULL;
	default:
		return AUTLS_DEFAULT_CIPHERS;
	}
}

/*
 * autls_profile_groups - return the key exchange groups for a profile
 * @profile: one of AUTLS_PROFILE_COMPATIBLE, AUTLS_PROFILE_SYSTEM,
 *           AUTLS_PROFILE_PQC
 *
 * COMPATIBLE returns hybrid-plus-classical groups with fallback.
 * PQC returns hybrid-only groups (no classical fallback).
 * SYSTEM returns NULL (defer to system crypto policy).
 */
const char *autls_profile_groups(int profile)
{
	switch (profile) {
	case AUTLS_PROFILE_COMPATIBLE:
		return AUTLS_COMPATIBLE_GROUPS;
	case AUTLS_PROFILE_PQC:
		return AUTLS_PQC_GROUPS;
	case AUTLS_PROFILE_SYSTEM:
		return NULL;
	default:
		return AUTLS_COMPATIBLE_GROUPS;
	}
}

/*
 * audit_value - return a printable crypto audit field value
 * @value: candidate audit field string
 */
static const char *audit_value(const char *value)
{
	return value && *value ? value : "?";
}

/*
 * check_format_result - validate snprintf-style return codes
 * @rc: snprintf return code
 * @buflen: output buffer length
 *
 * Returns 0 on success, -1 when formatting failed or truncated.
 */
static int check_format_result(int rc, size_t buflen)
{
	if (rc < 0 || (size_t)rc >= buflen)
		return -1;
	return 0;
}

/*
 * autls_format_crypto_session - format an AUDIT_CRYPTO_SESSION body
 * @buf: output buffer
 * @buflen: output buffer length
 * @session: negotiated TLS session audit fields
 *
 * Returns 0 on success, -1 if @buf is too small.
 */
int autls_format_crypto_session(char *buf, size_t buflen,
				const struct autls_audit_session *session)
{
	int rc;

	rc = snprintf(buf, buflen,
		"op=start direction=%s cipher=%s ksize=%d mac=<implicit> "
		"pfs=%s spid=%lld suid=%s rport=%u laddr=%s lport=%u ",
		audit_value(session->direction),
		audit_value(session->cipher),
		session->ksize,
		audit_value(session->pfs),
		session->spid,
		audit_value(session->suid),
		session->rport,
		audit_value(session->laddr),
		session->lport);
	return check_format_result(rc, buflen);
}

/*
 * autls_format_crypto_key_destroy - format an AUDIT_CRYPTO_KEY_USER body
 * @buf: output buffer
 * @buflen: output buffer length
 * @session: TLS session endpoint fields
 *
 * Returns 0 on success, -1 if @buf is too small.
 */
int autls_format_crypto_key_destroy(char *buf, size_t buflen,
				    const struct autls_audit_session *session)
{
	int rc;

	rc = snprintf(buf, buflen,
		"op=destroy kind=session fp=? direction=%s spid=%lld "
		"suid=%s rport=%u laddr=%s lport=%u ",
		audit_value(session->direction),
		session->spid,
		audit_value(session->suid),
		session->rport,
		audit_value(session->laddr),
		session->lport);
	return check_format_result(rc, buflen);
}

/*
 * autls_find_tls13_cipher - select a TLS 1.3 cipher matching a hash
 * @ssl: active SSL connection
 * @md: required hash algorithm, or NULL for SHA-256 default
 *
 * For TLS 1.3 external PSKs, the cipher determines the binder hash.
 * Both endpoints must use the same hash or the handshake fails.
 * RFC 9846 Section 4.3.11 specifies SHA-256 as the default for
 * externally established PSKs (one hash per PSK).
 *
 * When @md is non-NULL (client callback hint), returns a cipher
 * whose handshake digest matches @md. When @md is NULL, defaults
 * to SHA-256. Falls back to any TLS 1.3 cipher if no match.
 * Returns NULL if no TLS 1.3 cipher is configured.
 */
const SSL_CIPHER *autls_find_tls13_cipher(SSL *ssl, const EVP_MD *md)
{
	STACK_OF(SSL_CIPHER) *ciphers;
	const SSL_CIPHER *fallback = NULL;
	const EVP_MD *target;
	int i;

	ciphers = SSL_get_ciphers(ssl);
	if (ciphers == NULL)
		return NULL;

	/* Default to SHA-256 per RFC 9846 s4.3.11 for external PSKs */
	target = md ? md : EVP_sha256();

	for (i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
		const SSL_CIPHER *c = sk_SSL_CIPHER_value(ciphers, i);
		const char *ver = SSL_CIPHER_get_version(c);
		if (!ver || strcmp(ver, "TLSv1.3") != 0)
			continue;
		if (fallback == NULL)
			fallback = c;
		if (EVP_MD_type(SSL_CIPHER_get_handshake_digest(c))
		    == EVP_MD_type(target))
			return c;
	}
	return fallback;
}

/*
 * autls_find_tls13_cipher_strict - select a TLS 1.3 cipher matching
 * a digest, with no fallback
 * @ssl: active SSL connection
 * @md: required hash algorithm
 *
 * Like autls_find_tls13_cipher, but returns NULL when no configured
 * TLS 1.3 suite carries @md's handshake digest, instead of falling
 * back to any TLS 1.3 cipher.  The fallback silently builds a PSK
 * session whose binder digest differs from the intended bound hash,
 * which is a silent hash substitution; PSK binder construction must
 * use this strict form.
 */
const SSL_CIPHER *autls_find_tls13_cipher_strict(SSL *ssl, const EVP_MD *md)
{
	STACK_OF(SSL_CIPHER) *ciphers;
	int i;

	if (ssl == NULL || md == NULL)
		return NULL;
	ciphers = SSL_get_ciphers(ssl);
	if (ciphers == NULL)
		return NULL;

	for (i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
		const SSL_CIPHER *c = sk_SSL_CIPHER_value(ciphers, i);
		const char *ver = SSL_CIPHER_get_version(c);

		if (ver == NULL || strcmp(ver, "TLSv1.3") != 0)
			continue;
		if (EVP_MD_type(SSL_CIPHER_get_handshake_digest(c))
		    == EVP_MD_type(md))
			return c;
	}
	return NULL;
}

/*
 * autls_find_tls13_cipher_for_pending - select a TLS 1.3 cipher
 * matching the digest of the cipher OpenSSL has already selected
 * for this connection
 * @ssl: active SSL connection
 *
 * On the server side OpenSSL chooses the negotiated cipher from
 * the client's offer before it parses the PSK extension, and it
 * drops the PSK when the offered session's cipher digest does not
 * match that cipher.  A session built from the pending cipher
 * therefore carries the digest OpenSSL will compare against.
 * OpenSSL only documents a non-NULL pending cipher for the ALPN
 * callback; the NULL fallback below covers any callback ordering
 * where the pending cipher is not set yet.
 * Returns the selected cipher, or NULL if no TLS 1.3 cipher is
 * configured.
 */
const SSL_CIPHER *autls_find_tls13_cipher_for_pending(SSL *ssl)
{
	const SSL_CIPHER *pending = SSL_get_pending_cipher(ssl);

	if (pending == NULL)
		return autls_find_tls13_cipher(ssl, NULL);
	return autls_find_tls13_cipher(ssl,
			SSL_CIPHER_get_handshake_digest(pending));
}

/*
 * autls_parse_psk_hash_nid - parse a PSK binder hash name
 * @name: hash name string (sha256 or sha384, case-insensitive)
 * @log_fn: logging callback for error reporting
 *
 * TLS 1.3 external PSKs carry exactly one hash (RFC 9846 s4.3.11);
 * SHA-256 is the default when unspecified and SHA-384 is the only
 * other hash TLS 1.3 cipher suites use.  Returns an NID (NID_sha256
 * or NID_sha384) rather than an EVP_MD so callers that do not link
 * libcrypto (the config parsers' value checks) can share the
 * accepted-value semantics -- the auditd and audisp-remote parsers
 * accept exactly these two names, and the testbench pins that.
 * Returns the NID, or -1 when the name is unknown.
 */
int autls_parse_psk_hash_nid(const char *name, autls_log_fn log_fn)
{
	if (name == NULL)
		return -1;
	if (strcasecmp(name, "sha256") == 0)
		return NID_sha256;
	if (strcasecmp(name, "sha384") == 0)
		return NID_sha384;
	log_fn(LOG_ERR, "unknown PSK hash '%s'; must be sha256 or sha384",
	       name);
	return -1;
}

/*
 * autls_ciphersuites_have_digest - check the live context for a
 * ciphersuite matching a binder hash
 * @ctx: live SSL_CTX whose effective cipher list to inspect
 * @md: required binder hash
 *
 * Queries the context's effective list, so profiles that defer to
 * the system crypto policy are covered: their list only exists
 * inside the context.  A suite present anywhere in the list counts
 * (which suites are offered, and in which order, is the peer's
 * choice).
 * Returns 1 when at least one TLS 1.3 suite with the required
 * handshake digest is configured, 0 otherwise.
 */
int autls_ciphersuites_have_digest(const SSL_CTX *ctx, const EVP_MD *md)
{
	STACK_OF(SSL_CIPHER) *ciphers;
	int i;

	if (ctx == NULL || md == NULL)
		return 0;
	ciphers = SSL_CTX_get_ciphers((SSL_CTX *)ctx);
	if (ciphers == NULL)
		return 0;
	for (i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
		const SSL_CIPHER *c = sk_SSL_CIPHER_value(ciphers, i);
		const char *ver = SSL_CIPHER_get_version(c);

		if (ver == NULL || strcmp(ver, "TLSv1.3") != 0)
			continue;
		if (EVP_MD_type(SSL_CIPHER_get_handshake_digest(c))
		    == EVP_MD_type(md))
			return 1;
	}
	return 0;
}

/*
 * autls_filter_ciphersuites_digest - keep only the TLS 1.3 suites
 * whose handshake digest matches a bound hash
 * @ctx: SSL_CTX whose cipher list to adjust
 * @md: the PSK binder hash this endpoint is bound to
 *
 * OpenSSL fixes the negotiated cipher from the ClientHello offer
 * (client-offer order without server preference, the server's own
 * configured order under SSL_OP_CIPHER_SERVER_PREFERENCE) before
 * the PSK extension is parsed, and drops a PSK whose session
 * digest differs from that cipher.  Reordering alone does not
 * cover a server-preference collector whose own list leads a
 * different hash: it can pick a mismatching suite from the offer
 * tail. Offering ONLY suites that hash the bound binder removes
 * every suite the collector could mismatch on, from any
 * preference order, while the configured order is preserved
 * among the remaining suites.  Returns 0 on success, -1 on error
 * (the context is left unchanged; an empty result is an error the
 * caller reports).
 */
int autls_filter_ciphersuites_digest(SSL_CTX *ctx, const EVP_MD *md)
{
	STACK_OF(SSL_CIPHER) *ciphers;
	char buf[512];
	size_t used = 0;
	int i;

	if (ctx == NULL || md == NULL)
		return -1;
	ciphers = SSL_CTX_get_ciphers(ctx);
	if (ciphers == NULL)
		return -1;

	for (i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
		const SSL_CIPHER *c =
			sk_SSL_CIPHER_value(ciphers, i);
		const char *ver, *name;

		ver = SSL_CIPHER_get_version(c);
		if (ver == NULL || strcmp(ver, "TLSv1.3") != 0)
			continue;
		if (EVP_MD_type(SSL_CIPHER_get_handshake_digest(c))
		    != EVP_MD_type(md))
			continue;
		name = SSL_CIPHER_get_name(c);
		if (used > 0 && used + 1 < sizeof(buf))
			buf[used++] = ':';
		if (used + strlen(name) >= sizeof(buf))
			return -1;
		memcpy(buf + used, name, strlen(name));
		used += strlen(name);
	}
	if (used == 0)
		return -1;
	buf[used] = '\0';

	return SSL_CTX_set_ciphersuites(ctx, buf) == 1 ? 0 : -1;
}
