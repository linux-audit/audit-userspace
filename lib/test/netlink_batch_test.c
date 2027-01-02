/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Exercise the nonblocking receive loop without a kernel audit socket. */

#include "config.h"
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include "libaudit.h"
#include "private.h"

static unsigned int ready, calls;
static int bad_slot = -1;
static int interrupted;

/* Silence expected diagnostics for malformed test input. */
void audit_msg(int priority, const char *fmt, ...)
{
	(void)priority;
	(void)fmt;
}

/* Fill up to n slots with numbered messages, or return -1 and set errno. */
static int receive(struct mmsghdr *msgs, unsigned int n)
{
	calls++;
	if (interrupted || !ready) {
		errno = interrupted ? EINTR : EAGAIN;
		interrupted = 0;
		return -1;
	}
	if (n > ready)
		n = ready;
	for (unsigned int i = 0; i < n; i++) {
		struct msghdr *h = &msgs[i].msg_hdr;
		struct sockaddr_nl *addr = h->msg_name;
		struct nlmsghdr *hdr = h->msg_iov->iov_base;

		assert(h->msg_namelen == sizeof(*addr));
		assert(h->msg_iovlen == 1 && h->msg_flags == 0);
		*addr = (struct sockaddr_nl){ .nl_family = AF_NETLINK };
		*hdr = (struct nlmsghdr){ .nlmsg_type = AUDIT_USER,
			.nlmsg_seq = i, .nlmsg_len = NLMSG_LENGTH(2) };
		memcpy(NLMSG_DATA(hdr), "x", 2);
		msgs[i].msg_len = hdr->nlmsg_len;
		if ((int)i == bad_slot)
			h->msg_flags = MSG_TRUNC;
	}
	ready -= n;
	return n;
}

/* Require a single nonblocking syscall even for a partially full array. */
#define recvmmsg(fd, msgs, n, flags, timeout) \
	(assert((fd) == 0 && (flags) == MSG_DONTWAIT && !(timeout)), \
	 receive(msgs, n))
#include "../netlink.c"

/* Return zero when partial delivery, bounds and slot reuse all agree. */
int main(void)
{
	static struct audit_reply storage[AUDIT_MAX_REPLIES];
	struct audit_reply *replies[AUDIT_MAX_REPLIES];
	const unsigned int limit = AUDIT_MAX_REPLIES;

	for (unsigned int i = 0; i < limit; i++)
		replies[i] = &storage[i];
	assert(audit_get_replies(0, replies, 0) == -EINVAL);
	assert(audit_get_replies(0, replies, limit + 1) == -EINVAL);
	assert(calls == 0);
	assert(audit_get_replies(0, replies, limit) == -EAGAIN);
	ready = 1;
	interrupted = 1;
	assert(audit_get_replies(0, replies, limit) == 1);
	assert(calls == 3 && ready == 0);
	assert(replies[0]->type == AUDIT_USER);
	assert(strcmp(replies[0]->message, "x") == 0);

	/* A bad slot must never replace or renumber its neighbors. */
	ready = limit + 1;
	bad_slot = limit / 2;
	assert(audit_get_replies(0, replies, limit) == (int)limit);
	assert(calls == 4 && ready == 1);
	for (unsigned int i = 0; i < limit; i++) {
		if ((int)i == bad_slot)
			assert(replies[i]->type == NLMSG_NOOP);
		else {
			assert(replies[i]->type == AUDIT_USER);
			assert(replies[i]->nlh->nlmsg_seq == i);
		}
	}
	bad_slot = -1;
	assert(audit_get_replies(0, replies, 1) == 1);
	assert(replies[0]->type == AUDIT_USER && ready == 0);
	return 0;
}
