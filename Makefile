# SPDX-License-Identifier: GPL-2.0
#
# Makefile for SCTP support code.
#
PWD := $(shell pwd)

KVERSION := $(shell uname -r)
KERNEL_DIR := /usr/src/linux-headers-$(KVERSION)
KDIR := /lib/modules/$(KVERSION)/build

INCLUDEDIR = $(KERNEL_DIR)/include

#EXTRA_CFLAGS += -I $(KERNEL_DIR)
EXTRA_CFLAGS += -I $(INCLUDEDIR)

ifeq ($(TARGET),ataya)
EXTRA_CFLAGS += -DATAYA_MIGRATION_DEF
EXTRA_CFLAGS += -DATAYA_RESTORE_SSN_DEF
endif

# For 5.15.0-134 and above
# EXTRA_CFLAGS += -DATAYA_SUPPORT_VER_5_15_0_134

EXTRA_CFLAGS += -DDEBUG -g

obj-m += sctp.o
obj-m += sctp_diag.o

sctp-objs := sctp/sm_statetable.o \
			sctp/sm_statefuns.o \
			sctp/sm_sideeffect.o \
	  		sctp/protocol.o \
			sctp/endpointola.o \
			sctp/associola.o \
	  		sctp/transport.o \
			sctp/chunk.o \
			sctp/sm_make_chunk.o \
			sctp/ulpevent.o \
	  		sctp/inqueue.o \
			sctp/outqueue.o \
			sctp/ulpqueue.o \
	  		sctp/tsnmap.o \
			sctp/bind_addr.o \
			sctp/socket.o \
			sctp/primitive.o \
	  		sctp/output.o \
			sctp/input.o \
			sctp/debug.o \
			sctp/stream.o \
			sctp/auth.o \
	  		sctp/offload.o \
			sctp/stream_sched.o \
			sctp/stream_sched_prio.o \
	  		sctp/stream_sched_rr.o \
			sctp/stream_interleave.o \
			sctp/ataya_log.o

ifeq ($(TARGET),ataya)
sctp-objs += sctp/ataya_migration.o \
			sctp/ataya_ioctl.o
endif

ifdef ($(CONFIG_SCTP_DBG_OBJCNT),y)
sctp-objs += sctp/objcnt.o
endif

ifeq ($(CONFIG_PROC_FS),y)
sctp-objs += sctp/proc.o
endif

ifeq ($(CONFIG_SYSCTL),y)
sctp-objs += sctp/sysctl.o
endif

ifeq ($(CONFIG_IPV6),y)
sctp-objs += sctp/ipv6.o
else ifeq ($(CONFIG_IPV6),m)
sctp-objs += sctp/ipv6.o
endif

sctp_diag-objs := sctp/diag.o

all:
	echo $(EXTRA_CFLAGS)
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

