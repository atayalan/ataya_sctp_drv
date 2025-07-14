# ataya_sctp_drv
Ataya Linux  SCTP Driver for Dump and Restore Support

# Create a sctp kernel module
1) make TARGET=ataya, to include the ataya's dump and restore functionality
2) If you are making SCTP kernel module for the Linux kernel version > 5.15.0-134 then
   * Enable the flag EXTRA_CFLAGS += -DATAYA_SUPPORT_VER_5_15_0_134 in Makefile
   * make TARGET=ataya
