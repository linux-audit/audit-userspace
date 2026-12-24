/*
 * test-remote-config.c - tests for audisp-remote configuration parsing
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This software may be freely redistributed and/or modified under the
 * terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2, or (at your option) any
 * later version.
 */

#include "config.h"
#include <assert.h>
#include "remote-config.c"

static void test_parse_uint_rejects_narrowed_value(void)
{
	const struct nv_pair nv = {
		.name = "port",
		.value = "4294967297",
	};
	unsigned int value = 0;

	assert(parse_uint(&nv, 1, &value, 0, 65535) == 1);
}

static void test_parse_uint_accepts_range_limit(void)
{
	const struct nv_pair nv = {
		.name = "port",
		.value = "65535",
	};
	unsigned int value = 0;

	assert(parse_uint(&nv, 1, &value, 0, 65535) == 0);
	assert(value == 65535);
}

/* Check decimal ports and queue limits without changing them on error.
 * No arguments or return value.
 */
static void test_numeric_settings(void)
{
	remote_conf_t conf = { 0 };
	struct nv_pair nv = { .name = "port", .value = "0080" };

	assert(port_parser(&nv, 1, &conf) == 0);
	assert(conf.port == 80);
	nv.value = "80tcp";
	assert(port_parser(&nv, 1, &conf) == 1);
	nv.value = "";
	assert(port_parser(&nv, 1, &conf) == 1);
	nv.value = "65536";
	assert(port_parser(&nv, 1, &conf) == 1);
	assert(conf.port == 80);

	nv.name = "queue_depth";
	nv.value = "1";
	assert(depth_parser(&nv, 1, &conf) == 0);
	nv.value = "0";
	assert(depth_parser(&nv, 1, &conf) == 1);
	assert(conf.queue_depth == 1);
}

/*
 * test_legacy_tls_keywords_rejected - keep certificate options unsupported
 *
 * Returns: None.
 */
static void test_legacy_tls_keywords_rejected(void)
{
	static const char *legacy_keywords[] = {
		"tls_cert_file",
		"tls_key_file",
		"tls_ca_file",
	};
	size_t i;

	for (i = 0; i < sizeof(legacy_keywords) / sizeof(legacy_keywords[0]);
	     i++)
		assert(kw_lookup(legacy_keywords[i])->name == NULL);
}

/*
 * test_tls_psk_hash_parser - accepted values and rejection
 *
 * The accepted names must stay in lockstep with the collector-side
 * hash= values (autls_parse_psk_hash_nid) and the daemon's
 * tls_psk_hash parser; the matrix's binder-hash cases consume this
 * option per sender.
 * Returns: None.
 */
static void test_tls_psk_hash_parser(void)
{
	struct nv_pair nv;
	remote_conf_t conf;

	/* Start from the non-zero value so the sha256 pin below
	 * discriminates: PSK_HASH_SHA256 is the zero value, which
	 * memset alone already satisfies. */
	conf.tls_psk_hash = PSK_HASH_SHA384;
	memset(&nv, 0, sizeof(nv));
	nv.name = "tls_psk_hash";
	nv.value = "sha256";
	assert(tls_psk_hash_parser(&nv, 1, &conf) == 0);
	assert(conf.tls_psk_hash == PSK_HASH_SHA256);

	memset(&nv, 0, sizeof(nv));
	nv.name = "tls_psk_hash";
	nv.value = "SHA384";
	assert(tls_psk_hash_parser(&nv, 1, &conf) == 0);
	assert(conf.tls_psk_hash == PSK_HASH_SHA384);

	memset(&nv, 0, sizeof(nv));
	nv.name = "tls_psk_hash";
	nv.value = "sha512";
	assert(tls_psk_hash_parser(&nv, 1, &conf) == 1);
	/* reject path leaves the last accepted value in place */
	assert(conf.tls_psk_hash == PSK_HASH_SHA384);
}

int main(void)
{
	test_parse_uint_rejects_narrowed_value();
	test_parse_uint_accepts_range_limit();
	test_numeric_settings();
	test_legacy_tls_keywords_rejected();
	test_tls_psk_hash_parser();
	return 0;
}
