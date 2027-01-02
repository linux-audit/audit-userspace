# Copyright 2008,2014,2015 Red Hat Inc.
# All Rights Reserved.
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, write to the Free Software
# Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
#
# Authors:
#   Steve Grubb <sgrubb@redhat.com>
#

AM_CPPFLAGS = -I${top_srcdir} -I${top_srcdir}/lib -I${top_srcdir}/src \
	-I${top_srcdir}/common
AM_CFLAGS = -D_GNU_SOURCE -Wno-pointer-sign ${WFLAGS}
AM_LDFLAGS =
if HAVE_ASAN
AM_CFLAGS += ${ASAN_FLAGS}
AM_LDFLAGS += ${ASAN_FLAGS}
endif
check_PROGRAMS = ilist_test slist_test nvpair_test format_event_test \
	auditd_config_alloc_test ausearch_checkpt_test auditd_dispatch_test \
	ilist_alloc_test auditd_config_manager_test auditd_log_test \
	auditd_reconfigure_test \
	lol_alloc_test auditctl_key_test auditctl_list_alloc_test \
	delete_all_alloc_test ausearch_time_test auditctl_rule_file_test
TESTS = $(check_PROGRAMS) ausearch_options_test.sh ausearch_checkpoint_test.sh \
	ausearch_avc_short_comm_test.sh enriched_interpretations_test.sh
dist_check_SCRIPTS = ausearch_options_test.sh ausearch_checkpoint_test.sh \
	ausearch_avc_short_comm_test.sh enriched_interpretations_test.sh
EXTRA_DIST = ausearch_avc_short_comm.log
nvpair_test_LDADD = ${top_builddir}/src/ausearch-nvpair.o \
	${top_builddir}/common/libavl.la
ilist_test_LDADD = ${top_builddir}/src/ausearch-int.o \
	${top_builddir}/common/libavl.la
ilist_alloc_test_SOURCES = ilist_alloc_test.c
ilist_alloc_test_LDADD = ${top_builddir}/common/libavl.la
lol_alloc_test_CFLAGS = ${AM_CFLAGS} -I${top_srcdir}/common \
	-I${top_srcdir}/auparse
lol_alloc_test_SOURCES = lol_alloc_test.c
lol_alloc_test_LDADD = ${top_builddir}/common/libavl.la
slist_test_LDADD = ${top_builddir}/src/ausearch-string.o \
	${top_builddir}/common/libavl.la
format_event_test_CFLAGS = ${AM_CFLAGS} -D_REENTRANT -fno-strict-aliasing \
	-I${top_srcdir}/common -I${top_srcdir}/auparse \
	-I${top_srcdir}/audisp -I${top_srcdir}/src/libev
format_event_test_LDFLAGS = ${AM_LDFLAGS} -Wl,--wrap=writev \
	-Wl,--wrap=fstatfs -Wl,--wrap=fsync
format_event_test_SOURCES = format_event_test.c auditd_ready_test.c \
	${top_srcdir}/src/auditd-children.c \
	${top_srcdir}/src/auditd-event.c \
	${top_srcdir}/src/auditd-log.c \
	${top_srcdir}/src/auditd-reconfigure.c \
	${top_srcdir}/src/auditd-config.c \
	${top_srcdir}/src/auditd-sendmail.c \
	${top_srcdir}/src/auditd-dispatch.c
format_event_test_LDADD = ${top_builddir}/lib/libaudit.la \
	${top_builddir}/auparse/libauparse.la \
	${top_builddir}/audisp/libdisp.la \
	${top_builddir}/src/libev/libev.la \
	${top_builddir}/common/libaucommon.la -lpthread -lm $(gss_libs) $(LIBWRAP_LIBS)
auditd_config_alloc_test_SOURCES = auditd_config_alloc_test.c
auditd_config_alloc_test_LDADD = ${top_builddir}/common/libaucommon.la
auditd_config_alloc_test_CFLAGS = -D_GNU_SOURCE -Wno-pointer-sign ${WFLAGS} \
	-fno-strict-aliasing -I${top_srcdir}/common -I${top_srcdir}/src
ausearch_checkpt_test_CFLAGS = ${AM_CFLAGS} -I${top_srcdir}/auparse
ausearch_checkpt_test_SOURCES = ausearch_checkpt_test.c \
	${top_srcdir}/src/ausearch-checkpt.c
ausearch_time_test_CFLAGS = ${AM_CFLAGS} -I${top_srcdir}/auparse
ausearch_time_test_LDADD = ${top_builddir}/src/ausearch-time.o \
	${top_builddir}/common/libaucommon.la
ausearch_time_test_DEPENDENCIES = $(ausearch_time_test_LDADD)
auditd_dispatch_test_CFLAGS = ${AM_CFLAGS} -I${top_srcdir}/audisp \
	-I${top_srcdir}/src/libev
auditd_dispatch_test_SOURCES = auditd_dispatch_test.c
auditd_config_manager_test_SOURCES = auditd_config_manager_test.c
auditd_config_manager_test_LDADD = -lpthread
auditd_log_test_SOURCES = auditd_log_test.c ${top_srcdir}/src/auditd-log.c
auditd_log_test_LDFLAGS = ${AM_LDFLAGS} -Wl,--wrap=writev
auditd_reconfigure_test_CFLAGS = ${AM_CFLAGS} -I${top_srcdir}/src/libev
auditd_reconfigure_test_SOURCES = auditd_reconfigure_test.c
auditctl_key_test_SOURCES = auditctl_key_test.c \
	${top_srcdir}/src/auditctl-llist.c
auditctl_key_test_CFLAGS = ${AM_CFLAGS} -I${top_srcdir}/auparse
auditctl_key_test_LDADD = ${top_builddir}/lib/libaudit.la \
	${top_builddir}/auparse/libauparse.la \
	${top_builddir}/common/libaucommon.la
auditctl_list_alloc_test_SOURCES = auditctl_list_alloc_test.c \
	${top_srcdir}/src/auditctl-llist.c
auditctl_list_alloc_test_CFLAGS = ${AM_CFLAGS} -I${top_srcdir}/auparse
auditctl_list_alloc_test_LDADD = ${top_builddir}/lib/libaudit.la \
	${top_builddir}/auparse/libauparse.la \
	${top_builddir}/common/libaucommon.la
auditctl_rule_file_test_SOURCES = auditctl_rule_file_test.c \
	${top_srcdir}/src/auditctl-llist.c ${top_srcdir}/src/delete_all.c \
	${top_srcdir}/src/auditctl-listing.c
auditctl_rule_file_test_CFLAGS = ${AM_CFLAGS} -I${top_srcdir}/auparse \
	-I${top_srcdir}/common
auditctl_rule_file_test_LDADD = ${top_builddir}/lib/libaudit.la \
	${top_builddir}/auparse/libauparse.la \
	${top_builddir}/common/libaucommon.la
delete_all_alloc_test_SOURCES = delete_all_alloc_test.c
if ENABLE_LISTENER
format_event_test_SOURCES += \
        ${top_srcdir}/src/auditd-listen.c
format_event_test_CFLAGS += -DAUDITD_LISTEN_TEST
format_event_test_LDFLAGS += -Wl,--wrap=bind \
	-Wl,--wrap=socket -Wl,--wrap=listen \
	-Wl,--wrap=getaddrinfo -Wl,--wrap=freeaddrinfo
if ENABLE_TLS
format_event_test_CFLAGS += -I${top_srcdir}/autls $(OPENSSL_CFLAGS)
format_event_test_CFLAGS += -DAUDITD_EXE=\"$(sbindir)/auditd\"
format_event_test_LDADD += ${top_builddir}/autls/libautls.la

# Direct src/test builds bypass the top-level SUBDIRS ordering.
${top_builddir}/autls/libautls.la:
	$(MAKE) $(AM_MAKEFLAGS) -C ${top_builddir}/autls libautls.la
endif
endif

if ENABLE_LISTENER
if ENABLE_TLS
# Production-pair TLS PSK handshake matrix: real collector context
# (auditd-listen.c) against the real sender (audisp-remote.c).
noinst_PROGRAMS = tls_psk_collector_test
tls_psk_collector_test_CFLAGS = ${AM_CFLAGS} -D_REENTRANT \
	-fno-strict-aliasing -I${top_srcdir}/common \
	-I${top_srcdir}/auparse -I${top_srcdir}/audisp \
	-I${top_srcdir}/src/libev -I${top_srcdir}/autls \
	$(OPENSSL_CFLAGS) -DAUDITD_LISTEN_TEST \
	-DAUDITD_EXE=\"$(sbindir)/auditd\"
tls_psk_collector_test_SOURCES = tls_psk_collector_test.c \
	${top_srcdir}/src/auditd-children.c \
	${top_srcdir}/src/auditd-event.c \
	${top_srcdir}/src/auditd-log.c \
	${top_srcdir}/src/auditd-reconfigure.c \
	${top_srcdir}/src/auditd-config.c \
	${top_srcdir}/src/auditd-sendmail.c \
	${top_srcdir}/src/auditd-dispatch.c \
	${top_srcdir}/src/auditd-listen.c
tls_psk_collector_test_LDADD = ${top_builddir}/lib/libaudit.la \
	${top_builddir}/auparse/libauparse.la \
	${top_builddir}/audisp/libdisp.la \
	${top_builddir}/src/libev/libev.la \
	${top_builddir}/common/libaucommon.la \
	${top_builddir}/autls/libautls.la \
	-lpthread -lm $(gss_libs) $(LIBWRAP_LIBS)
TESTS += tls_psk_matrix_test.sh
dist_check_SCRIPTS += tls_psk_matrix_test.sh
endif
endif
