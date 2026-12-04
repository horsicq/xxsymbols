/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf_loclists.h"
#include "xxfclib/formats/executable/elf/xx_query_elf_symbols.h"
#include "../../src/query/symtab/xxsym_leb_private.h"
#include <stdio.h>
#include <string.h>

/* Minimal address resolver exercises the real GNU decoder in isolation. */
typedef struct loc_state { struct { struct { bool big_endian; } info; } s; } loc_state;
typedef struct dw_address { loc_state *state; unsigned resolutions; } dw_address;
static bool dw_addr(void *user, uint64_t index, uint64_t *value)
{
    dw_address *address=user;
    address->resolutions++;
    if(index>1) return false;
    *value=0x100+index*0x20;
    return true;
}
#include "../../src/query/dwarf/xxsym_dwarf_gnu_loc_private.h"

#define CHECK(x) do { checks++; if(!(x)) { fprintf(stderr,"DWARF_SHARED fail line %d: %s\n",__LINE__,#x); return 1; } } while(0)
int main(void)
{
    static const uint8_t strings[]={'a','b','c',0};
    static const uint8_t compressed[]={90,76,73,66,0,0,0,0,0,0,0,4,120,156,75,76,74,102,0,0,3,116,1,39};
    static const uint8_t lines[]={41,0,0,0,4,0,31,0,0,0,1,1,1,251,14,13,0,1,1,1,1,0,0,0,1,0,0,1,0,108,97,114,103,101,46,99,0,0,0,0,0,1,0,1,1};
    xx_dwarf_section sections[2]={{0}};
    xx_dwarf_section_set set={0};
    xx_dwarf_open_status status;
    xx_dwarf *a,*b;
    unsigned checks=0;
    loc_state state={0};
    dw_address address={&state,0};
    const uint8_t loc[]={1,127,2,0,1,1,0,0x50,0};
    const uint8_t undefined_kind[]={4,0,1,0,0};
    const uint8_t *expression;
    size_t at=0,length;
    uint64_t lo,hi,size;
    sections[0].name=".debug_str"; sections[0].data=strings; sections[0].size=sizeof(strings);
    sections[1].name=".debug_line"; sections[1].data=lines; sections[1].size=sizeof(lines);
    set.sections=sections; set.section_count=2; set.address_size=8;
    a=xx_dwarf_open_sections_shared(&set,NULL,UINT32_MAX,&status);
    CHECK(a && status==XX_DWARF_OPEN_OK);
    CHECK(xx_dwarf_get_section_data(a,XX_DWARF_SECTION_STR,&size)==strings && size==sizeof(strings));
    CHECK(xx_dwarf_get_number_of_line_rows(a)==2 && xx_dwarf_has_valid_line_table(a));
    b=xx_dwarf_open_sections_shared_lines(&set,NULL,UINT32_MAX,a,&status);
    CHECK(b && status==XX_DWARF_OPEN_OK);
    CHECK(xx_dwarf_get_line_row(a,0)==xx_dwarf_get_line_row(b,0));
    CHECK(xx_dwarf_get_line_file(a,0)==xx_dwarf_get_line_file(b,0));
    CHECK(xx_dwarf_get_address_line_row(a,0)==xx_dwarf_get_address_line_row(b,0));
    xx_dwarf_free(b); xx_dwarf_free(a);
    sections[0].name=".zdebug_str"; sections[0].data=compressed; sections[0].size=sizeof(compressed);
    set.section_count=1;
    a=xx_dwarf_open_sections_shared(&set,NULL,UINT32_MAX,&status);
    CHECK(a && status==XX_DWARF_OPEN_OK);
    CHECK(xx_dwarf_get_section_data(a,XX_DWARF_SECTION_STR,&size)!=compressed && size==sizeof(strings));
    CHECK(!memcmp(xx_dwarf_get_section_data(a,XX_DWARF_SECTION_STR,NULL),strings,sizeof(strings)));
    xx_dwarf_free(a);
    sections[0].name=".debug_str"; sections[0].data=strings;
    sections[0].size=UINT64_C(512)*1024*1024+1;
    CHECK(!xx_dwarf_open_sections_shared(&set,NULL,UINT32_MAX,&status) && status==XX_DWARF_OPEN_BAD_FORMAT);
    sections[0].data=NULL; sections[0].size=1;
    CHECK(!xx_dwarf_open_sections_shared(&set,NULL,UINT32_MAX,&status) && status==XX_DWARF_OPEN_BAD_FORMAT);
    CHECK(dw_gnu_loc_next(&address,loc,sizeof(loc),&at,&lo,&hi,&expression,&length)==XX_DWARF_LOCLISTS_ENTRY);
    CHECK(address.resolutions==2 && lo==0x100 && hi==0x120 && length==1 && *expression==0x50);
    CHECK(dw_gnu_loc_next(&address,loc,sizeof(loc),&at,&lo,&hi,&expression,&length)==XX_DWARF_LOCLISTS_END);
    at=0;
    CHECK(dw_gnu_loc_next(&address,undefined_kind,sizeof(undefined_kind),&at,&lo,&hi,&expression,&length)==XX_DWARF_LOCLISTS_MALFORMED);
    printf("DWARF_SHARED: checks=%u borrowed_bytes=1 shared_line_pointers=3 masked_zdebug=copied section_limit=checked GNU_unused_base=skipped GNU_kind4=undefined\n",checks);
    return 0;
}
