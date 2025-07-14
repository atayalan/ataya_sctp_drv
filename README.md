# Ataya SCTP Linux Kernel Driver Development

Ataya Linux  SCTP Driver for Dump and Restore Support

## Branches
  * `main` - This branch is used to keep notes about this repository
  * `vx.x.x` - The branch will be created based on Ataya SCTP driver version, and format major.minor.subversion

# Compile

For native SCTP driver,
```sh
make clean
make
```

For Ataya SCTP driver,
```sh
make TARGET=ataya clean
make TARGET=ataya
```

If you are making SCTP kernel module for the Linux kernel version > 5.15.0-134 then
   * Enable the flag EXTRA_CFLAGS += -DATAYA_SUPPORT_VER_5_15_0_134 in Makefile
   * make TARGET=ataya clean
   * make TARGET=ataya

# Runtime update the sctp kernel module
* rmmod sctp
* insmod sctp OR modprobe sctp
* modinfo sctp

# Copy to sctp_ko repository

<a>1</a>: git clone -b BranchName https://github.com/atayalan/sctp_ko

<a>2</a>: cd sctp_ko

<a>3</a>: cp ataya_sctp_drv/sctp.ko ./sctp-\`uname -r\`.ko

<a>4</a>: Commit the code


