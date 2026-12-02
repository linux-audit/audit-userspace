/* recovery_integration_test.c -- exercise public file queue recovery */
/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "config.h"
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
#include "auplugin.h"
#include "persistent-queue.h"

static int observed_fd;
static int crash_in_callback;

/* Report the callback and optionally simulate a crash before its record
 * can be acknowledged. */
static void record_callback(const char *record)
{
	assert(record[0] == 'A');
	assert(write(observed_fd, "A", 1) == 1);
	if (crash_in_callback)
		_exit(0);
}

/* SIGUSR1 wakes the inbound thread after the second callback returns. */
static void stop_handler(int sig)
{
	(void)sig;
	auplugin_stop();
}

/* The feed entrypoint must reject a file queue before invoking CALLBACK. */
static void feed_callback(auparse_state_t *au, auparse_cb_event_t event,
			  void *user_data)
{
	(void)au;
	(void)event;
	(void)user_data;
	abort();
}

/* Run one plugin process against PATH. The second process receives no new
 * input, so its callback can only come from the saved queue. */
static void run_plugin(const char *path, int send_record, int crash)
{
	int inbound[2], observed[2], status;
	struct pollfd pfd;
	struct sigaction sa = {0};
	pid_t pid;
	char marker;

	assert(pipe(inbound) == 0);
	assert(pipe(observed) == 0);
	pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		close(inbound[1]);
		close(observed[0]);
		observed_fd = observed[1];
		crash_in_callback = crash;
		sa.sa_handler = stop_handler;
		assert(sigaction(SIGUSR1, &sa, NULL) == 0);
		if (auplugin_init(inbound[0], 2,
				  AUPLUGIN_Q_IN_FILE | AUPLUGIN_Q_CREAT |
				  AUPLUGIN_Q_SYNC, path) != 0)
			_exit(2);
		auplugin_event_loop(record_callback);
		_exit(0);
	}
	close(inbound[0]);
	close(observed[1]);
	if (send_record)
		assert(write(inbound[1], "A\n", 2) == 2);
	pfd.fd = observed[0];
	pfd.events = POLLIN;
	assert(poll(&pfd, 1, 5000) == 1);
	assert(read(observed[0], &marker, 1) == 1 && marker == 'A');
	if (!crash)
		assert(kill(pid, SIGUSR1) == 0);
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(inbound[1]);
	close(observed[0]);
}

int main(void)
{
	char path[] = "/tmp/auplugin-recovery-XXXXXX";
	struct queue *queue;
	int inbound[2];
	int fd = mkstemp(path);

	assert(fd >= 0);
	assert(close(fd) == 0);
	run_plugin(path, 1, 1);
	run_plugin(path, 0, 0);
	queue = q_open(Q_IN_FILE, path, 2, QUEUE_ENTRY_SIZE);
	assert(queue != NULL);
	assert(q_queue_length(queue) == 0);
	assert(q_append(queue, "B\n") == 0);
	q_close(queue);
	assert(pipe(inbound) == 0);
	assert(auplugin_init(inbound[0], 2, AUPLUGIN_Q_IN_FILE |
			     AUPLUGIN_Q_SYNC, path) == 0);
	errno = 0;
	assert(auplugin_event_feed(feed_callback, 0, NULL) == -1);
	assert(errno == ENOTSUP);
	assert(close(inbound[0]) == 0);
	assert(close(inbound[1]) == 0);
	queue = q_open(Q_IN_FILE, path, 2, QUEUE_ENTRY_SIZE);
	assert(queue != NULL);
	assert(q_queue_length(queue) == 1);
	q_close(queue);
	assert(unlink(path) == 0);
	return 0;
}
