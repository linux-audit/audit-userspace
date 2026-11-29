/* Simulate the list allocator failing while aulast handles SYSTEM_BOOT. */
#include "aulast-llist.h"

/* Return the allocation-failure result without inserting a session. */
static int fail_create_session(llist *l, uid_t auid, int pid, int session,
			       unsigned long serial)
{
	return 0;
}

/* Substitute at the call site so LTO cannot inline the real allocator. */
#define list_create_session fail_create_session
#include "../aulast.c"
