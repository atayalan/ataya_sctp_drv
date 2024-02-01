// SPDX-License-Identifier: GPL-2.0-or-later

#include "ataya_log.h"

int ataya_dbg_lvl = 1;

int get_adbg_lvl(){
    return ataya_dbg_lvl;
}

void set_adbg_lvl(int val){
    ataya_dbg_lvl = val;
}