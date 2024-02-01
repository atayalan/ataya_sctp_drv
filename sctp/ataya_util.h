// SPDX-License-Identifier: GPL-2.0-or-later

#ifndef __ATAYA_UTIL_H__
#define __ATAYA_UTIL_H__ 

static inline void dump_data_bytes(u8 *buf, u16 len, char *dump_str)
{
    u16 i, n;
    char str[512], *strp;

    ASCTP_LOG4("Dump Data of: %s\n", dump_str);

    strp = &str[0];
    for (i = 0; i < len; i++) {
        if (i % 16 == 0) {
            *strp = '\0';
            strp = &str[0];
            ASCTP_LOG4("%s\n", str);
        }
        n = sprintf(strp, "%02x ", buf[i]);
        strp += n;
    }
    *strp = '\0';
    ASCTP_LOG4("%s\n", str);
}

#endif