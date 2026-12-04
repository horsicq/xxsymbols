/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxfclib/formats/executable/elf/xx_query_elf_symbols.h"
#include "../../src/query/dwarf/xxsym_dwarf_dwp_index_private.h"
#include <stdio.h>
#include <string.h>
int main(void)
{
    uint8_t bytes[16] = {0};
    unsigned be, v, n, checks = 0;
    uint32_t version;
    for (be=0; be<2; be++) for (v=2; v<=5; v+=3)
    {
        memset(bytes,0,sizeof(bytes));
        bytes[be ? (v==2 ? 3 : 1) : 0]=(uint8_t)v;
        if (!dw_dwp_header(bytes,sizeof(bytes),be!=0,&version) || version!=v) return 1;
        ++checks;
        for(n=0;n<16;n++) { if(dw_dwp_header(bytes,n,be!=0,&version)) return 2; ++checks; }
        if(v==5)
        {
            bytes[2]=1;
            if(dw_dwp_header(bytes,sizeof(bytes),be!=0,&version)) return 3;
            ++checks;
            bytes[2]=0; bytes[3]=1;
            if(dw_dwp_header(bytes,sizeof(bytes),be!=0,&version)) return 4;
            ++checks;
        }
    }
    printf("DWP_HEADER: LE/BE v2/v5 padding/truncation checks=%u\n",checks);
    return 0;
}
