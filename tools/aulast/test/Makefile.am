CONFIG_CLEAN_FILES = *.loT *.rej *.orig
EXTRA_DIST = aulast_filters_test.sh
noinst_PROGRAMS = aulast_llist_test
TESTS = aulast_llist_test aulast_filters_test.sh

AM_CPPFLAGS = -I${top_srcdir}/tools/aulast

aulast_llist_test_SOURCES = aulast_llist_test.c ${top_srcdir}/tools/aulast/aulast-llist.c
if HAVE_ASAN
aulast_llist_test_CFLAGS = ${ASAN_FLAGS}
aulast_llist_test_LDFLAGS = ${ASAN_FLAGS}
else
aulast_llist_test_LDFLAGS = -static
endif

# Run the normal command with a deterministic reboot allocation failure.
check_PROGRAMS = aulast_boot_oom
aulast_boot_oom_SOURCES = aulast_boot_oom.c ../aulast-llist.c
aulast_boot_oom_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/auparse \
	-I$(top_srcdir)/lib
aulast_boot_oom_CFLAGS = -D_GNU_SOURCE $(ASAN_FLAGS)
aulast_boot_oom_LDFLAGS = $(ASAN_FLAGS)
aulast_boot_oom_LDADD = $(top_builddir)/auparse/libauparse.la
