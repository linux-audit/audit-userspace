/*
 * test-af-unix.c - stdin framing and socket tests for audisp-af_unix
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

#define main audisp_af_unix_main
#include "audisp-af_unix.c"
#undef main

/*
 * Check octal modes and decimal queue depths on a temporary socket.
 * No arguments or return value. A bad mode must not consume the depth.
 */
static void test_socket_options(void)
{
	char dir[] = "/tmp/audisp-af-unix-XXXXXX";
	char name[sizeof(dir) + 8];
	char *args[] = { "audisp-af_unix", "0660", name, "string", "8k" };

	assert(mkdtemp(dir));
	snprintf(name, sizeof(name), "%s/socket", dir);
	assert(setup_socket(5, args) == 0);
	assert(mode == 0660 && queue_depth == DEFAULT_QUEUE_DEPTH);
	close(sock);
	assert(unlink(name) == 0);

	mode = 0;
	args[1] = "0668";
	args[4] = "008";
	assert(setup_socket(5, args) == 0);
	assert(mode == 0640 && queue_depth == 8);
	close(sock);
	assert(unlink(name) == 0);
	assert(rmdir(dir) == 0);
	sock = -1;
	path = NULL;
	mode = 0;
	format = -1;
	queue_depth = DEFAULT_QUEUE_DEPTH;
}

/* Read and compare len output bytes from fd; abort on missing/extra data. */
static void check_output(int fd, const char *expected, size_t len)
{
	char buf[QUEUE_ENTRY_SIZE];
	size_t used = 0;
	ssize_t rc;

	while (used < len) {
		rc = read(fd, buf + used, len - used);
		assert(rc > 0);
		used += rc;
	}
	assert(memcmp(buf, expected, len) == 0);
	assert(read(fd, buf, sizeof(buf)) == -1);
	assert(errno == EAGAIN || errno == EWOULDBLOCK);
}

/*
 * Feed size-byte records of protocol ver to stdin in chunk-byte fragments,
 * then check output in out_format. Returns nothing; failures abort.
 */
static void test_fragmented_input(size_t chunk, unsigned int ver,
				  format_t out_format, size_t size)
{
	struct audit_dispatcher_header hdr = {
		.ver = ver,
		.hlen = sizeof(hdr),
		.type = AUDIT_SYSCALL,
		.size = size,
	};
	char frame[MAX_AUDIT_EVENT_FRAME_SIZE];
	char expected[QUEUE_ENTRY_SIZE];
	size_t total = sizeof(hdr) + size, expected_len;
	int input[2], output[2], record;

	assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, input) == 0);
	assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, output) == 0);
	assert(dup2(input[1], STDIN_FILENO) == STDIN_FILENO);
	close(input[1]);
	inbound_protocol = -1;
	format = out_format;
	client = 1;
	stop = 0;
	conn = output[0];
	queue = q_open(DEFAULT_QUEUE_DEPTH, QUEUE_ENTRY_SIZE);
	assert(queue);

	/* A following complete record must stay aligned after fragmentation. */
	for (record = 0; record < 2; record++) {
		size_t offset = 0;

		memcpy(frame, &hdr, sizeof(hdr));
		memset(frame + sizeof(hdr), 'a' + record, size);
		if (format == F_BINARY) {
			memcpy(expected, frame, total);
			expected_len = total;
		} else {
			int len = snprintf(expected, sizeof(expected), "%s%.*s\n",
				ver == AUDISP_PROTOCOL_VER ?
				"type=SYSCALL msg=" : "", (int)size,
				frame + sizeof(hdr));

			assert(len > 0 && (size_t)len < sizeof(expected));
			expected_len = len;
		}
		while (offset < total) {
			size_t len = total - offset;

			if (!record && len > chunk)
				len = chunk;
			assert(write(input[0], frame + offset, len) ==
			       (ssize_t)len);
			offset += len;
			read_audit_record(STDIN_FILENO);
			assert(!stop);
			if (offset < total) {
				assert(q_empty(queue));
				/* Repeated EAGAIN must retain the same fragment. */
				read_audit_record(STDIN_FILENO);
				assert(!stop && q_empty(queue));
			}
		}
		assert(q_queue_length(queue) == 1);
		send_queue();
		assert(q_empty(queue));
		check_output(output[1], expected, expected_len);
	}
	close(input[0]);
	read_audit_record(STDIN_FILENO);
	assert(stop);
	close(conn);
	close(output[1]);
	q_close(queue);
}

/*
 * Only a closed socket should be replaced. A second startup must leave
 * a live socket and regular files alone. No arguments or return value.
 */
static void test_leftover_socket(void)
{
	char dir[] = "test-af-unix.XXXXXX";
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	const struct sockaddr *sa = (const struct sockaddr *)&addr;
	const char *name = addr.sun_path;
	struct stat st;
	int fd, listener, peer;

	assert(mkdtemp(dir));
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/events", dir);

	/* Another instance may still be between bind and listen. */
	listener = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(listener >= 0);
	assert(bind(listener, sa, sizeof(addr)) == 0);
	assert(create_af_unix_socket(name, 0640) == -1);
	assert(listen(listener, 1) == 0);
	assert(create_af_unix_socket(name, 0640) == -1);

	/* The first connection on the original listener must be ours. */
	assert(accept(listener, NULL, NULL) == -1);
	assert(errno == EAGAIN || errno == EWOULDBLOCK);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(fd >= 0);
	assert(connect(fd, sa, sizeof(addr)) == 0);
	peer = accept(listener, NULL, NULL);
	assert(peer >= 0);
	close(peer);
	close(fd);
	close(listener);

	assert(lstat(name, &st) == 0 && S_ISSOCK(st.st_mode));
	assert(create_af_unix_socket(name, 0640) == 0);
	close(sock);
	assert(unlink(name) == 0);

	fd = open(name, O_CREAT | O_WRONLY, 0600);
	assert(fd >= 0);
	close(fd);
	assert(create_af_unix_socket(name, 0640) == -1);
	assert(lstat(name, &st) == 0 && S_ISREG(st.st_mode));
	assert(unlink(name) == 0);
	assert(rmdir(dir) == 0);
}

/* Exercise both protocols and output formats; return zero on success. */
int main(void)
{
	const size_t chunks[] = { 1, 8, 16, 20, MAX_AUDIT_EVENT_FRAME_SIZE };
	unsigned int ver;
	format_t out_format;
	size_t i;
	int saved_stdin = dup(STDIN_FILENO);

	assert(saved_stdin >= 0);
	test_socket_options();
	for (ver = AUDISP_PROTOCOL_VER; ver <= AUDISP_PROTOCOL_VER2; ver++) {
		for (out_format = F_BINARY; out_format <= F_STRING; out_format++) {
			for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
				test_fragmented_input(chunks[i], ver, out_format, 32);
				test_fragmented_input(chunks[i], ver, out_format, 0);
			}
			test_fragmented_input(257, ver, out_format,
					      MAX_AUDIT_MESSAGE_LENGTH);
		}
	}
	assert(dup2(saved_stdin, STDIN_FILENO) == STDIN_FILENO);
	close(saved_stdin);
	test_leftover_socket();
	return 0;
}
