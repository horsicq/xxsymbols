/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/query/xxsym_query_backend.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); return 1; } } while(0)
typedef struct fixture { unsigned closed, kind; bool bad; } fixture;
static void close_fixture(void *p) { ++((fixture *)p)->closed; }
static xxsym_status resolve(void *p,uint64_t rva,const xxsym_query_filter *filter,xxsym_symbol_info *out)
{
    fixture *f=(fixture *)p; (void)filter;
    if(f->bad) return XXSYM_E_BAD_FORMAT;
    if(rva<16 || rva>=32) return XXSYM_E_NOT_FOUND;
    memset(out,0,sizeof(*out)); out->id=XXSYM_MAKE_ID(XXSYM_SOURCE_PDB,1); out->kind=f->kind;
    out->name="test"; out->raw_name="test"; out->rva=16; out->size=16; return XXSYM_OK;
}
static xxsym_status byname(void *p,const char *name,uint32_t flags,xxsym_symbol_info *out)
{ (void)flags; return strcmp(name,"test")==0?resolve(p,16,NULL,out):XXSYM_E_NOT_FOUND; }
static xxsym_status symbols(void *p,const xxsym_query_filter *filter,xxsym_symbol_fn cb,void *user)
{
    xxsym_symbol_info info; xxsym_status s; unsigned i; (void)filter;
    for(i=0;i<8;++i) { s=resolve(p,16,NULL,&info); if(s!=XXSYM_OK) return s; s=cb(user,&info); if(s!=XXSYM_OK) return s; }
    return XXSYM_OK;
}
static xxsym_status counted(void *p,const xxsym_symbol_info *s) { size_t *n=(size_t *)p; if(s->va!=0x1010) return XXSYM_E_BAD_FORMAT; ++*n; return XXSYM_OK; }
static bool cancel(void *p) { (void)p; return true; }
static xxsym_status rejected(void *p,const xxsym_symbol_info *s) { (void)p; (void)s; return XXSYM_E_NOT_FOUND; }
#include "abi_compat.h"
int main(void)
{
    fixture pdb={0,XXSYM_SYM_FUNCTION,false},symtab={0,XXSYM_SYM_PUBLIC,false};
    xxsym_backend_vtable v={0},w; xxsym_backend b={0}; xxsym_module_info info={0},after;
    xxsym_module *m=NULL,*missing=NULL; xxsym_space *s=NULL,*other=NULL; xxsym_mapping_id id,id2;
    xxsym_mapping_info map; xxsym_symbol_info symbol; xxsym_module_options opts; xxsym_query_filter filter={0};
    uint64_t va; size_t n; char text[64]; const unsigned char bytes[]={1,2,3};
    CHECK(compatibility() == 0);
    info.struct_size=sizeof(info); info.name="sample.dll"; info.machine=XXSYM_MACHINE_X64; info.address_size=8;
    info.image_size=256; info.load_base=0x1000;
    CHECK(xxsym_module_create(&info,&m)==XXSYM_OK);
    v.struct_size=sizeof(v); v.abi_version=XXSYM_QUERY_ABI_VERSION; v.source=XXSYM_SOURCE_PDB;
    v.close=close_fixture; v.resolve_address=resolve; v.resolve_name=byname; v.enum_symbols=symbols;
    b.vtable=&v; b.state=&pdb; CHECK(xxsym_query_attach_backend(m,&b)==XXSYM_OK);
    w=v; w.source=XXSYM_SOURCE_SYMTAB; b.vtable=&w; b.state=&symtab;
    CHECK(xxsym_query_attach_backend(m,&b)==XXSYM_OK);
    CHECK(xxsym_module_resolve_address(m,20,NULL,&symbol)==XXSYM_OK && symbol.kind==XXSYM_SYM_FUNCTION && symbol.va==0x1010 && symbol.displacement==4);
    CHECK(xxsym_format_symbol(&symbol,XXSYM_FMT_MODULE_QUALIFIED|XXSYM_FMT_OFFSET,text,sizeof(text),NULL)==XXSYM_OK && strcmp(text,"sample.dll!test+0x4")==0);
    CHECK(xxsym_module_rva_to_va(m,256,&va)==XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_rebase(m,UINT64_MAX-8)==XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_space_create(&s)==XXSYM_OK && xxsym_space_create(&other)==XXSYM_OK);
    CHECK(xxsym_space_add_module(s,m,0x5000,256,"SAMPLE.DLL",&id)==XXSYM_OK);
    CHECK(xxsym_space_add_module(other,m,0,256,NULL,&id2)==XXSYM_OK);
    CHECK(xxsym_space_add_module(s,m,0x50ff,256,NULL,NULL)==XXSYM_E_OVERLAP);
    CHECK(xxsym_space_find_module(s,0x5100,&map)==XXSYM_E_NOT_FOUND);
    CHECK(xxsym_space_resolve_address(s,0x5014,NULL,&symbol)==XXSYM_OK && symbol.va==0x5010);
    CHECK(xxsym_space_resolve_name(s,"sample","test",XXSYM_MATCH_MODULE_NOCASE,&symbol)==XXSYM_OK && symbol.va==0x5010);
    CHECK(xxsym_space_rebase_module(s,id,0x7000)==XXSYM_OK);
    CHECK(xxsym_space_find_module(s,0x5014,&map)==XXSYM_E_NOT_FOUND);
    CHECK(xxsym_space_resolve_address(other,20,NULL,&symbol)==XXSYM_OK && symbol.va==16);
    CHECK(xxsym_module_get_info(m,&after)==XXSYM_OK && after.load_base==0x1000);
    filter.struct_size=sizeof(filter); filter.limit=3; n=0;
    CHECK(xxsym_module_enum_symbols(m,&filter,counted,&n)==XXSYM_OK && n==3);
    CHECK(xxsym_module_enum_symbols(m,&filter,rejected,NULL)==XXSYM_E_NOT_FOUND);
    filter.cancel=cancel; CHECK(xxsym_module_enum_symbols(m,&filter,counted,&n)==XXSYM_E_CANCELLED);
    pdb.bad=true; CHECK(xxsym_module_resolve_address(m,20,NULL,&symbol)==XXSYM_E_BAD_FORMAT); pdb.bad=false;
    CHECK(xxsym_module_release(m)==XXSYM_OK && pdb.closed==0);
    CHECK(xxsym_space_unload_module(s,id)==XXSYM_OK && pdb.closed==0);
    CHECK(xxsym_space_release(other)==XXSYM_OK && pdb.closed==1 && symtab.closed==1);
    CHECK(xxsym_space_module_count(s,&n)==XXSYM_OK && n==0);
    CHECK(xxsym_space_release(s)==XXSYM_OK);
    CHECK(xxsym_module_default_options(&opts)==XXSYM_OK && !opts.allow_symbol_server);
    CHECK(opts.abi_version == 3u);
    opts.abi_version = 1u;
    CHECK(xxsym_module_open_memory("unrelated",bytes,sizeof(bytes),&opts,&missing)==XXSYM_E_NOT_FOUND && !missing);
    opts.abi_version = 2u;
    CHECK(xxsym_module_open_memory("unrelated", bytes, sizeof(bytes), &opts, &missing) == XXSYM_E_NOT_FOUND && !missing);
    opts.abi_version = 4u;
    CHECK(xxsym_module_open_memory("unrelated", bytes, sizeof(bytes), &opts, &missing) == XXSYM_E_INVALID_ARGUMENT && !missing);
    opts.abi_version = 0u;
    CHECK(xxsym_module_open_memory("unrelated", bytes, sizeof(bytes), &opts, &missing) == XXSYM_E_INVALID_ARGUMENT && !missing);
    opts.abi_version = 3u;
    opts.max_input_bytes=1; CHECK(xxsym_module_open_memory("limit",bytes,sizeof(bytes),&opts,&missing)==XXSYM_E_LIMIT);
    puts("DISPATCH_OK: provider priority, errors, bounded cancellation, shared mappings, independent rebases, lifetime and overflow");
    return 0;
}
