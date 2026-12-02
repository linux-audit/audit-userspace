# Makefile.am --
# Copyright 2025 Red Hat Inc.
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
# License along with this program; see the file COPYING.lib. If not, write to
# the Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor 
# Boston, MA 02110-1335, USA.
# 
# Authors:
#   Steve Grubb <sgrubb@redhat.com>
#

SUBDIRS = test
VERSION_INFO = 1:0
AM_CFLAGS = -fPIC -DPIC -D_GNU_SOURCE ${WFLAGS}
AM_CPPFLAGS = -I${top_srcdir} -I${top_srcdir}/lib -I${top_srcdir}/common \
	-I${top_srcdir}/auparse -I${top_srcdir}/auplugin \
	-I${top_srcdir}/audisp -I${top_srcdir}/src

lib_LTLIBRARIES = libauplugin.la
include_HEADERS = auplugin.h

libauplugin_la_SOURCES = auplugin-fgets.c auplugin.c pqueue.c \
	pqueue-migrate.c
noinst_HEADERS = pqueue.h pqueue-migrate.h
libauplugin_la_LDFLAGS = -Wl,-z,relro -version-info $(VERSION_INFO)
libauplugin_la_LIBADD = ${top_builddir}/audisp/libqueue.la \
	${top_builddir}/auparse/libauparse.la \
	${top_builddir}/common/libpersistentqueue.la -lpthread

