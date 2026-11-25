# Ataya SCTP Linux Kernel Driver Development

Ataya Linux  SCTP Driver for Dump and Restore Support

## Branches
  * `vx.x.x` - The branch will be created based on Ataya SCTP driver version, and format major.minor.subversion
  * `v0.0.2` - Ubuntu kernel support branch for `5.15.0.x`
  * `v0.0.3` - Ubuntu kernel support branch for `6.8.0.x`
  * `v0.0.4` - Ubuntu kernel support branch for `7.0.0.x`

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

The build uses the running kernel's headers through `uname -r`. To build for
another installed kernel, pass its version and the compiler that built it:

```sh
make TARGET=ataya KVERSION=6.8.0-149-generic CC=x86_64-linux-gnu-gcc-13
```

# Runtime update the sctp kernel module
* rmmod sctp
* insmod sctp OR modprobe sctp
* modinfo sctp

# Copy to sctp_ko repository

<a>1</a>: git clone -b BranchName https://github.com/atayalan/sctp_ko

<a>2</a>: cd sctp_ko

<a>3</a>: cp ataya_sctp_drv/sctp.ko ./sctp-\`uname -r\`.ko

<a>4</a>: Commit the code
