# ataya_sctp_drv
Ataya Linux  SCTP Driver for Dump and Restore Support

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

# Copy to sctp_ko repository

<a>1</a>: git clone -b <BranchName> https://github.com/atayalan/sctp_ko

<a>2</a>: cd sctp_ko

<a>3</a>: cp ataya_sctp_drv/sctp.ko ./sctp-`uname -r`.ko

<a>4</a>: Commit the code
