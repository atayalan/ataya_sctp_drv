// SPDX-License-Identifier: GPL-2.0-or-later

#ifndef __ATAYA_LOG_H__
#define __ATAYA_LOG_H__

#define DBG(level, fmt, args...) do {      \
    if (level <= get_adbg_lvl()) {               \
        printk_ratelimited("[ASCTP]: %s: "fmt, __func__, ##args);       \
    } \
} while(0)

#define ASCTP_LOG0(fmt, args...) DBG(0, fmt, ##args)  // *
#define ASCTP_LOG1(fmt, args...) DBG(1, fmt, ##args)  // ERROR
#define ASCTP_LOG2(fmt, args...) DBG(2, fmt, ##args)  // WARNING
#define ASCTP_LOG3(fmt, args...) DBG(3, fmt, ##args)  // INFO
#define ASCTP_LOG4(fmt, args...) DBG(4, fmt, ##args)  // DEBUG

extern int get_adbg_lvl(void);
extern void set_adbg_lvl(int);

#endif // __ATAYA_LOG_H__