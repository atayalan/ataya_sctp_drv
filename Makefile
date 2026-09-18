# SPDX-License-Identifier: GPL-2.0
#
# Makefile for SCTP support code.
#
PWD := $(shell pwd)

KVERSION := $(shell uname -r)
KERNEL_DIR := /usr/src/linux-headers-$(KVERSION)
KDIR := /lib/modules/$(KVERSION)/build

# Kernel version parsing
KMAJ = $(shell echo $(KVERSION) | \
sed -e 's/^\([0-9][0-9]*\)\.[0-9][0-9]*\.[0-9][0-9]*-[0-9][0-9][0-9]*.*/\1/')
KMIN = $(shell echo $(KVERSION) | \
sed -e 's/^[0-9][0-9]*\.\([0-9][0-9]*\)\.[0-9][0-9]*-[0-9][0-9][0-9]*.*/\1/')
KPATCH = $(shell echo $(KVERSION) | \
sed -e 's/^[0-9][0-9]*\.[0-9][0-9]*\.\([0-9][0-9]*\)-[0-9][0-9][0-9]*.*/\1/')
KBUILD = $(shell echo $(KVERSION) | \
sed -e 's/^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*-\([0-9][0-9][0-9]*\).*/\1/')

# Function to compare kernel versions
# Usage: $(call kver_ge, major, minor, patch, build)
# Returns 1 if the current kernel version is greater than or equal to the specified version
# Returns 0 otherwise
# Example: $(call kver_ge, 5, 15, 0, 134)
# This checks if the current kernel version is greater than or equal to 5.15.0-134
kver_ge = $(shell \
echo test | awk '{if($(KMAJ) < $(1)) {print 0} else { \
if($(KMAJ) > $(1)) {print 1} else { \
if($(KMIN) < $(2)) {print 0} else { \
if($(KMIN) > $(2)) {print 1} else { \
if($(KPATCH) < $(3)) {print 0} else { \
if($(KPATCH) > $(3)) {print 1} else { \
if($(KBUILD) < $(4)) {print 0} else { print 1 } \
}}}}}}}' \
)

INCLUDEDIR = $(KERNEL_DIR)/include

#ccflags-y += -I $(KERNEL_DIR)
ccflags-y += -I $(INCLUDEDIR)

ifeq ($(TARGET),ataya)
ccflags-y += -DATAYA_MIGRATION_DEF
ccflags-y += -DATAYA_RESTORE_SSN_DEF
endif

# For 5.15.0-134 and above
ifeq ($(call kver_ge,5,15,0,134),1)
ccflags-y += -DATAYA_SUPPORT_VER_5_15_0_134
endif

ccflags-y += -DDEBUG -g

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
			sctp/stream_sched_fc.o \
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
	echo $(ccflags-y)
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
