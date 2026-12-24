/*
 * af_unix.c - implementation of the audisp-af_unix plugin
 * Copyright (c) 2023 Red Hat Inc.
 * All Rights Reserved.
 *
 * This software may be freely redistributed and/or modified under the
 * terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2, or (at your option) any
 * later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; see the file COPYING. If not, write to the
 * Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor
 * Boston, MA 02110-1335, USA.
 *
 * Authors:
 *   Steve Grubb <sgrubb@redhat.com>
 */

#include "config.h"
#include <stdio.h>
#include <syslog.h>
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#ifdef HAVE_MALLINFO2
#include <malloc.h>
#endif
#include <libgen.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <dirent.h>
#include <sys/un.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#ifdef HAVE_LIBCAP_NG
#include <cap-ng.h>
#endif
#include "libaudit.h"
#include "common.h"
#include "auplugin.h"
#include "audispd-pconfig.h"
#include "queue.h"

#define DEFAULT_PATH AUDIT_RUN_DIR"/audispd_events"
#define STATE_FILE AUDIT_RUN_DIR"/af_unix.state"
//#define DEBUG

/* Global Data */
static volatile int stop = 0, hup = 0, usr1 = 0;
char rx_buf[MAX_AUDIT_EVENT_FRAME_SIZE+1];
int sock = -1, conn = -1, client = 0;
struct pollfd pfd[3];
unsigned mode = 0;
format_t format = -1;
char *path = NULL;
int inbound_protocol = -1;

#ifdef HAVE_MALLINFO2
static struct mallinfo2 last_mi;
#endif

#define DEFAULT_QUEUE_DEPTH 512
#define V1_TEXT_PREFIX (32+12) // largest record type + formatting
#define QUEUE_ENTRY_SIZE (MAX_AUDIT_EVENT_FRAME_SIZE+V1_TEXT_PREFIX+1)

static size_t queue_depth = DEFAULT_QUEUE_DEPTH;
static struct queue *queue;
static const unsigned char *out_buf;
static size_t out_len;
static size_t out_off;

/*
 * SIGTERM handler
 *
 * Only honor the signal if it comes from the parent process so that other
 * tasks (cough, systemctl, cough) can't make the plugin exit without
 * the dispatcher in agreement. Otherwise it will restart the plugin.
 */
static void term_handler(int sig, siginfo_t *info, void *ucontext)
{
	if (info && info->si_pid != getppid())
		return;
	stop = 1;
}

/*
 * SIGHUP handler: re-read config
 */
static void hup_handler(int sig)
{
	hup = 1;
}

static void usr1_handler(int sig)
{
	usr1 = 1;
}

#ifdef HAVE_MALLINFO2
static void write_memory_state(FILE *f)
{
	struct mallinfo2 mi = mallinfo2();

	fprintf(f, "glibc arena (total memory) is: %zu KiB, was: %zu KiB\n",
		(size_t)mi.arena/1024, (size_t)last_mi.arena/1024);
	fprintf(f, "glibc uordblks (in use memory) is: %zu KiB, was: %zu KiB\n",
		(size_t)mi.uordblks/1024,(size_t)last_mi.uordblks/1024);
	fprintf(f,"glibc fordblks (total free space) is: %zu KiB, was: %zu KiB\n",
		(size_t)mi.fordblks/1024,(size_t)last_mi.fordblks/1024);

	memcpy(&last_mi, &mi, sizeof(struct mallinfo2));
}
#endif

static void write_state_report(void)
{
	char buf[64];
	mode_t u = umask(0137); // allow 0640
	FILE *f = fopen(STATE_FILE, "w");
	umask(u);
	if (f == NULL)
		return;

	time_t now = time(NULL);
	strftime(buf, sizeof(buf), "%x %X", localtime(&now));
	fprintf(f, "current time = %s\n", buf);
	fprintf(f, "client_connected = %s\n", client ? "yes" : "no");
	fprintf(f, "queue_length = %zu\n", q_queue_length(queue));
	fprintf(f, "max_queue_length = %zu\n", q_max_queue_length(queue));
	fprintf(f, "queue_size = %zu\n", q_queue_size(queue));
#ifdef HAVE_MALLINFO2
	write_memory_state(f);
#endif
	fclose(f);
}

/*
 * Return 1 if addr still names a socket left behind after a crash or
 * failed shutdown cleanup. If in doubt, leave the path alone and return 0.
 */
static int stale_socket(const struct sockaddr_un *addr)
{
	const struct sockaddr *sa = (const struct sockaddr *)addr;
	struct stat before, after;
	int fd, refused;

	if (lstat(addr->sun_path, &before) || !S_ISSOCK(before.st_mode))
		return 0;

	/*
	 * Linux returns EPROTOTYPE for a datagram lookup of a bound stream
	 * socket, even before listen(). This avoids queuing a connection
	 * on a running plugin. Only ECONNREFUSED indicates a stale socket.
	 */
	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return 0;
	refused = connect(fd, sa, sizeof(*addr)) < 0 && errno == ECONNREFUSED;
	close(fd);

	/* Another instance may have replaced the socket during the lookup. */
	return refused && lstat(addr->sun_path, &after) == 0 &&
		S_ISSOCK(after.st_mode) && before.st_dev == after.st_dev &&
		before.st_ino == after.st_ino;
}

int create_af_unix_socket(const char *spath, int mode)
{
	struct sockaddr_un addr;
	socklen_t len;
	int rc, cmd, one = 1;

	sock = socket(PF_UNIX, SOCK_STREAM, 0);
	if (sock < 0) {
		syslog(LOG_ERR, "Couldn't open af_unix socket (%s)",
		       strerror(errno));
		return -1;
	}
	setsockopt(sock, SOL_SOCKET, SO_REUSEADDR,
		   (char *)&one, sizeof (int));
#ifdef DEBUG
	printf("%o %s\n", mode, spath);
#else
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(&addr.sun_path[0], 108, "%.107s", spath);
	len = sizeof(addr);

	if (stale_socket(&addr) && unlink(addr.sun_path) < 0 &&
	    errno != ENOENT) {
		syslog(LOG_ERR, "Failed to unlink stale socket %s (%s)",
		       addr.sun_path, strerror(errno));
		close(sock);
		return -1;
	}

	rc = bind(sock, (const struct sockaddr *)&addr, len);
	if (rc < 0) {
		syslog(LOG_ERR, "Couldn't bind af_unix socket (%s)",
		       strerror(errno));
		close(sock);
		return -1;
	}
	rc = chmod(spath, mode);
	if (rc < 0) {
		syslog(LOG_ERR, "Couldn't chmod %s to %04o (%s)",
		       spath, mode, strerror(errno));
		unlink(spath);
		close(sock);
		return -1;
	}
	// Put socket in nonblock mode and don't leak the descriptor
	cmd = fcntl(sock, F_GETFL);
	fcntl(sock, F_SETFL, cmd|FNDELAY|FD_CLOEXEC);

	// Make socket listening...won't block
	(void)listen(sock, 1);
#endif
	return 0;
}

int setup_socket(int argc, char *argv[])
{
	int have_mode = 0;

	for (int i = 1; i < argc; i++) {
		char *arg = argv[i];
		if (isdigit((unsigned char)arg[0])) {
			unsigned long value;

			/* Consume the mode even when it is invalid. */
			if (!have_mode) {
				have_mode = 1;
				if (parse_unsigned_arg(arg, 8, 07777, &value))
					syslog(LOG_ERR, "Invalid mode %s", arg);
				else
					mode = value;
			} else if (parse_unsigned_arg(arg, 10, SIZE_MAX,
						      &value) || value == 0) {
				syslog(LOG_ERR, "Invalid queue depth %s", arg);
				queue_depth = DEFAULT_QUEUE_DEPTH;
			} else
				queue_depth = value;
		} else if (strchr(arg, '/') != NULL) {
			// parse path
			char* base;
			path = arg;
			// Make sure there are directories
			base = strchr(path, '/');
			if (base) {
				DIR* d;
				char* dir = strdup(path);
				base = dirname(dir);
				d = opendir(base);
				if (d) {
					closedir(d);
					free(dir);
				} else {
					syslog(LOG_ERR,
					       "Couldn't open %s (%s)",
					       base, strerror(errno));
					free(dir);
					exit(1);
				}
			} else {
				syslog(LOG_ERR, "Malformed path %s",
				       path);
				exit(1);
			}
		} else {
			if (strcmp(arg, "string") == 0)
				format = F_STRING;
			else if (strcmp(arg, "binary") == 0)
				format = F_BINARY;
			else
				syslog(LOG_ERR, "Invalid format detected");
		}
	}

	if (mode == 0 || path == NULL || format == -1) {
		syslog(LOG_ERR, "Bad or not enough arguments, using defaults");
		if (mode == 0) {
			mode = 0640;
			syslog(LOG_INFO, "Using default mode");
		}
		if (path == NULL) {
			path = DEFAULT_PATH;
			syslog(LOG_INFO, "Using default path");
		}
		if (format == -1) {
			format = F_STRING;
			syslog(LOG_INFO, "Using default format");
		}
	}
	if (queue_depth == DEFAULT_QUEUE_DEPTH)
		syslog(LOG_INFO, "Using default queue depth");

	return create_af_unix_socket(path, mode);
}

static int event_to_string(struct audit_dispatcher_header *hdr,
			   char *data, char **out, int *outlen)
{
	char *v = NULL, *ptr, unknown[32];
	int len;

	if (inbound_protocol == F_BINARY) {
		if (hdr->ver == AUDISP_PROTOCOL_VER) {
			const char *type;

			/* Get the event formatted */
			type = audit_msg_type_to_name(hdr->type);
			if (type == NULL) {
				snprintf(unknown, sizeof(unknown),
					 "UNKNOWN[%u]", hdr->type);
				type = unknown;
			}
			len = asprintf(&v, "type=%s msg=%.*s\n",
				       type, hdr->size, data);
		} else if (inbound_protocol == F_BINARY &&
			   hdr->ver == AUDISP_PROTOCOL_VER2) {
			// Protocol 2 events are already formatted
			len = asprintf(&v, "%.*s\n", hdr->size, data);
		} else
			len = 0;
	} else if (inbound_protocol == F_STRING) {
		// Inbound strings start at the hdr
		len = asprintf(&v, "%s\n", (char *)hdr);
	} else
		len = 0;
	if (len <= 0) {
		*out = NULL;
		*outlen = 0;
		return -1;
	}

	/* Strip newlines from event record except the last one */
	ptr = v;
	while ((ptr = strchr(ptr, 0x0A)) != NULL) {
		if (ptr != &v[len-1])
			*ptr = ' ';
		else
			break; /* Done - exit loop */
	}

	*out = v;
	*outlen = len;
	return 1;
}

/*
 * read_binary_record - read a binary dispatcher record
 * @fd:  input descriptor
 * @hdr: pointer to header storage
 * @data: pointer to data storage
 *
 * This function reads exactly sizeof(*hdr) bytes followed by hdr->size
 * bytes from @fd.  It returns the total bytes read or -1 on error and
 * 0 when EOF is reached. EAGAIN preserves partial input; the caller must
 * reuse the same header and data storage until the record is complete.
 */
static int read_binary_record(int fd, struct audit_dispatcher_header *hdr,
			      char *data)
{
	/* stdin is a nonblocking stream; a record may span poll callbacks. */
	static size_t header_read, data_read;
	ssize_t rc;

	while (header_read < sizeof(*hdr)) {
		rc = read(fd, (char *)hdr + header_read,
			  sizeof(*hdr) - header_read);
		if (rc <= 0) {
			if (rc < 0 && errno == EINTR)
				continue;
			goto incomplete;
		}
		header_read += rc;
	}

	if (hdr->size > MAX_AUDIT_MESSAGE_LENGTH)
		hdr->size = MAX_AUDIT_MESSAGE_LENGTH;

	while (data_read < hdr->size) {
		rc = read(fd, data + data_read, hdr->size - data_read);
		if (rc <= 0) {
			if (rc < 0 && errno == EINTR)
				continue;
			goto incomplete;
		}
		data_read += rc;
	}

	header_read = data_read = 0;
	return sizeof(*hdr) + hdr->size;

incomplete:
	if (rc == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
		header_read = data_read = 0;
	return rc;
}

int failed_append = 0;
void read_audit_record(int ifd)
{
	int len;

	// If it's the first call, detect which inbound protocol we are using
	if (inbound_protocol == -1) {
		unsigned char peek[4];
		ssize_t rc;

		// audisp uses socketpair to setup stdin, use recvfrom to
		// peek into what the protocol might be
		rc = recvfrom(ifd, peek, sizeof(peek), MSG_PEEK, NULL, NULL);
		if (rc < 0) {
			if (errno == ENOTSOCK) {
				// Let's assume it is a file which means string
				inbound_protocol = F_STRING;
				goto resolved;
			}
			syslog(LOG_ERR, "recvfrom failed (%s)",
			       strerror(errno));
			stop = 1;
			return;
		}
		if (rc == 0) {
			stop = 1;
			return;
		}
		// If its string, there will be an ascii letter in the first
		// character. If it's binary, it will be a 1 (0 is ancient)
		if (peek[0] == 1 || peek[0] == 0)
			inbound_protocol = F_BINARY;
		else
			inbound_protocol = F_STRING;
	}

resolved:
	if (inbound_protocol == F_BINARY) {
		struct audit_dispatcher_header *hdr =
			(struct audit_dispatcher_header *)rx_buf;
		char *data = rx_buf + sizeof(*hdr);

		len = read_binary_record(ifd, hdr, data);
		if (len <= 0) {
			if (len == 0)
				stop = 1;
			return;
		}

		if (client && !stop) {
			// in binary - out string
			if (format == F_STRING) {
				char *str = NULL;
				int str_len = 0;

				if (event_to_string(hdr, data, &str,
						    &str_len) < 0)
					return;

				if (q_append(queue, str, str_len, true) != 0) {
					if (failed_append < 5)
						syslog(LOG_ERR,
				  "Dropping event - queue append failed (%s)",
						       strerror(errno));
					failed_append++;
					free(str);
				} else
					failed_append = 0;
			} else if (format == F_BINARY) {// in binary,out binary
				int total = sizeof(*hdr) + hdr->size;
				char *buf = malloc(total);
				if (buf) {
					memcpy(buf, hdr, sizeof(*hdr));
					memcpy(buf + sizeof(*hdr), data,
					       hdr->size);
					if (q_append(queue, buf, total, true)
								     != 0) {
						if (failed_append < 5)
							syslog(LOG_ERR,
				  "Dropping event - queue append failed (%s)",
							   strerror(errno));
						failed_append++;
						free(buf);
					} else
						failed_append = 0;
				}
			}
		}
	} else {
		// auplugin_fgets_more uses blen - 1 as its chunk threshold, so it
		// must receive the same buffer length as auplugin_fgets.
		do {
			len = auplugin_fgets(rx_buf, sizeof(rx_buf), ifd);
			if (len > 0) {
				if (client && !stop) {
					// in string - out string
					if (format == F_STRING) {
						if (q_append(queue, rx_buf,
							     len, false) != 0)
							syslog(LOG_ERR,
						    "Queue append failed (%s)",
							       strerror(errno));
					} else if (format == F_BINARY) {
						// in string - out binary
						struct audit_dispatcher_header hdr;

						hdr.ver = AUDISP_PROTOCOL_VER2;
						hdr.hlen = sizeof(struct audit_dispatcher_header);
						hdr.type = 0;
						hdr.size = len;
						int total = sizeof(hdr) + len;
						char *buf = malloc(total);
						if (buf) {
							memcpy(buf, &hdr,
							       sizeof(hdr));
							memcpy(buf+sizeof(hdr),
							       rx_buf, len);
							if (q_append(queue, buf,
								     total,
								true) != 0) {
								syslog(LOG_ERR,
						     "Queue append failed (%s)",
							       strerror(errno));
								free(buf);
							}
						}
					}
				}
			} else if (len < 0) {
				syslog(LOG_ERR, "auplugin_fgets failed: %m");
				stop = 1;
			} else if (auplugin_fgets_eof())
				stop = 1;
		} while (!stop &&
			 auplugin_fgets_more(sizeof(rx_buf)));
	}
}

void accept_connection(void)
{
	int tmp_conn;

	do {
		tmp_conn = accept4(sock, NULL,NULL, SOCK_NONBLOCK|SOCK_CLOEXEC);
	} while (tmp_conn < 0 && errno == EINTR);

	if (tmp_conn >= 0) {
		if (conn < 0) {
			syslog(LOG_INFO, "Client connected");
			client = 1;
			conn = tmp_conn;
		} else
			close(tmp_conn);
	}
}

static void send_queue(void)
{
	ssize_t rc;

	while (!q_empty(queue) && client && !stop) {
		if (out_off == 0) {
			int r = q_peek(queue, &out_buf, &out_len);
			if (r <= 0) {
				if (r < 0)
					syslog(LOG_ERR,
					       "Queue peek failed (%s)",
					       strerror(errno));
				return;
			}
		}

		do {
			rc = write(conn, out_buf + out_off,
				   out_len - out_off);
		} while (rc < 0 && errno == EINTR);
		if (rc < 0) {
			if (errno == EAGAIN)
				return;
			if (errno == EPIPE) {
				close(conn);
				conn = -1;
				client = 0;
				auplugin_fgets_clear();
				out_off = 0;
				out_len = 0;
				out_buf = NULL;
			}
			return;
		}
		out_off += rc;
		if (out_off == out_len) {
			q_drop_head(queue);
			out_off = 0;
			out_len = 0;
			out_buf = NULL;
		}
	}
}

void event_loop(int ifd)
{
	// setup poll
	pfd[0].fd = ifd;	//stdin
	pfd[0].events = POLLIN;
	pfd[1].fd = sock;	// listen socket
	pfd[1].events = POLLIN;

	// loop on poll until stop - not doing HUP for now
	while (!stop) {
		int rc;

		if (usr1) {
			write_state_report();
			usr1 = 0;
		}

		if (client) {
			pfd[2].fd = conn;       // the client
			pfd[2].events = POLLHUP;
			if (!q_empty(queue))
				pfd[2].events |= POLLOUT;
		}

		rc = poll(pfd, 2 + client, -1);
		if (rc < 0) {
			if (stop)
				break;

			if (errno == EINTR)
				continue;

			syslog(LOG_WARNING, "Poll error (%s), exiting",
			       strerror(errno));
			return;
		}
		if (rc > 0) {
			if (client && (pfd[2].revents & POLLHUP)) {
				// client hung up, do this first in case
				// an inbound audit record is available
				close(conn);
				conn = -1;
				client = 0;
				auplugin_fgets_clear();
				out_off = 0;
				out_len = 0;
				out_buf = NULL;
			}
			// auditd closed it's socket, exit
			if (pfd[0].revents & POLLHUP) {
				syslog(LOG_INFO,
				       "Auditd closed it's socket - exiting");
				return;
			}
			if (pfd[0].revents & POLLIN) {
				// Inbound audit event
				read_audit_record(ifd);
			}

			if (pfd[1].revents & POLLIN) {
				// someone connected, accept it
				accept_connection();
				send_queue();
			}

			if (client && (pfd[2].revents & POLLOUT))
				send_queue();
		}
	}
	if (stop == 1)
		syslog(LOG_INFO,
		       "audisp-af_unix plugin is exiting on TERM request");
}


int main(int argc, char *argv[])
{
	struct sigaction sa;
	int i, ifd;

	/* Register sighandlers */
	sa.sa_flags = 0;
	sigemptyset(&sa.sa_mask);
	/* Ignore all signals by default */
	sa.sa_handler = SIG_IGN;
	for (i=1; i<NSIG; i++)
		sigaction( i, &sa, NULL );

	/* Set handler for the ones we care about */
	sa.sa_handler = hup_handler;
	sa.sa_flags = 0;
	sigaction(SIGHUP, &sa, NULL);
	sa.sa_handler = usr1_handler;
	sigaction(SIGUSR1, &sa, NULL);
	sa.sa_sigaction = term_handler;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGTERM, &sa, NULL);
	/* Set STDIN non-blocking */
	(void) umask( umask( 077 ) | 027 );
	ifd = 0;
#ifdef DEBUG
	ifd = open("test.log", O_RDONLY);
#endif
	fcntl(ifd, F_SETFL, O_NONBLOCK);

	// Initialize the socket
	if (setup_socket(argc, argv)) {
		syslog(LOG_ERR,"audisp-af_unix plugin exiting due to errors "
		       "setting up socket");
		exit(1);
	}

#ifdef HAVE_LIBCAP_NG
	// Drop capabilities
	capng_clear(CAPNG_SELECT_BOTH);
	if (capng_apply(CAPNG_SELECT_BOTH))
		syslog(LOG_WARNING, "audisp-af_unix plugin was unable to "
		       "drop capabilities, continuing with elevated priviles");
#endif
	queue = q_open(queue_depth, QUEUE_ENTRY_SIZE);
	if (queue == NULL) {
		syslog(LOG_ERR, "Unable to create queue (%s)",
		       strerror(errno));
		exit(1);
	}
	syslog(LOG_INFO, "audisp-af_unix plugin is listening for events");
	event_loop(ifd);

	/*
	 * Closing first would let a restart reclaim the socket as stale
	 * before we unlink the path, removing the new listener instead.
	 */
	if (conn >= 0) close(conn);
	if (unlink(path) == -1) {
		syslog(LOG_WARNING, "Failed to unlink socket %s (%s)",
		       path, strerror(errno));
	}
	if (sock >= 0) close(sock);
	q_close(queue);

	return 0;
}

