/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_query.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#include "../../src/query/symtab/xxsym_native_private.h"
#include "../../src/query/dwarf/xxsym_dwarf_expr_private.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#ifdef INLINE_OOM
__declspec(dllimport) void oom_test_arm(size_t);
__declspec(dllimport) size_t oom_test_count(void);
__declspec(dllimport) size_t oom_test_injected(void);
__declspec(dllimport) ptrdiff_t oom_test_live(void);
__declspec(dllimport) size_t oom_test_bytes(void);
__declspec(dllimport) size_t oom_test_large(void);
__declspec(dllimport) size_t oom_test_line_parses(void);
#endif
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x); return 1; } } while (0)
#define CAP 32768
static size_t checks, pc_checks;
static unsigned polls, stop_after;
static bool cancel(void *p) { (void)p; return ++polls >= stop_after; }
typedef struct instances
{
    xxsym_inline_frame_ex *frames;
    size_t count;
    xxsym_module *module;
    xxsym_space *space;
    xxsym_mapping_id mapping;
    xxsym_status error;
    bool dump;
} instances;
static xxsym_status collect(void *user, const xxsym_inline_frame_ex *frame)
{
    instances *c = user;
    if (c->count == CAP) return XXSYM_E_LIMIT;
    if (c->count && c->module)
    {
        const xxsym_inline_frame_ex *last = &c->frames[c->count-1];
        ++checks;
        if (frame->entry_rva < last->entry_rva ||
            (frame->entry_rva == last->entry_rva && frame->inline_id <= last->inline_id))
            return XXSYM_E_BAD_FORMAT;
    }
    c->frames[c->count++] = *frame;
    return c->error;
}
/* Equality is checked after the callback has returned, as the API requires. */
static xxsym_status validate(instances *c)
{
    size_t i;
    if (!c->module) return XXSYM_OK;
    for (i = 0; i < c->count; i++)
    {
        xxsym_inline_frame_ex by_id = {0};
        xxsym_line_info zero = {0};
        xxsym_status st;
        by_id.struct_size = sizeof(by_id);
        st = c->space ? xxsym_space_get_inline_by_id(c->space,c->mapping,c->frames[i].inline_id,&by_id)
                      : xxsym_module_get_inline_by_id(c->module,c->frames[i].inline_id,&by_id);
        ++checks;
        if (st || memcmp(&c->frames[i],&by_id,sizeof(by_id)) || memcmp(&c->frames[i].line,&zero,sizeof(zero)))
            return XXSYM_E_BAD_FORMAT;
    }
    return XXSYM_OK;
}
static xxsym_status module_instances(xxsym_module *m, xxsym_symbol_id id, const xxsym_query_filter *filter,
                                    xxsym_inline_instance_fn callback, instances *c)
{
    xxsym_status st = xxsym_module_get_inline_instances(m,id,filter,callback,c);
    xxsym_status eq = validate(c);
    return eq ? eq : st;
}
static xxsym_status space_instances(xxsym_space *space, xxsym_mapping_id map, xxsym_symbol_id id,
                                   const xxsym_query_filter *filter, xxsym_inline_instance_fn callback, instances *c)
{
    xxsym_status st = xxsym_space_get_inline_instances(space,map,id,filter,callback,c);
    xxsym_status eq = validate(c);
    return eq ? eq : st;
}
#define xxsym_module_get_inline_instances module_instances
#define xxsym_space_get_inline_instances space_instances

static int open_module(const char *path, xxsym_source source, xxsym_module **out)
{
    xxsym_module_options options;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.source_mask = 1u << source;
    options.enable_symtab_fallback = source == XXSYM_SOURCE_SYMTAB;
    CHECK(xxsym_module_open_file(path,&options,out) == XXSYM_OK);
    return 0;
}
static bool contains(const instances *c, xxsym_symbol_id id)
{
    size_t i;
    for (i=0;i<c->count;i++) if (c->frames[i].inline_id == id) return true;
    return false;
}
static int one(const char *path, xxsym_source source, bool fixture, bool dump, size_t minimum)
{
    xxsym_module *m = NULL;
    xxsym_s_native *native;
    instances expected = {0}, actual = {0}, all = {0};
    xxsym_module_info info = {0};
    xxsym_query_filter filter = {0};
    xxsym_symbol_id *origins;
    size_t origin_count=0, i, j, total=0, nested=0, aliases=0;
    expected.frames = calloc(CAP,sizeof(*expected.frames));
    actual.frames = calloc(CAP,sizeof(*actual.frames));
    all.frames = calloc(CAP,sizeof(*all.frames));
    origins = calloc(CAP,sizeof(*origins));
    CHECK(expected.frames && actual.frames && all.frames && origins);
    CHECK(open_module(path,source,&m) == 0);
    native = xxsym_query_native_state(m,source);
    CHECK(native && native->all_inline_instances);
    CHECK(native->all_inline_instances(native,NULL,collect,&expected) == XXSYM_OK);
    CHECK(expected.count >= minimum);
    if (!minimum)
    {
        CHECK(expected.count == 0);
        CHECK(xxsym_module_release(m) == XXSYM_OK);
        free(expected.frames); free(actual.frames); free(all.frames); free(origins);
        puts("INLINE_SKELETON_ONLY: instances=0");
        return 0;
    }
    for (i=0;i<expected.count;i++)
    {
        xxsym_symbol_id origin = expected.frames[i].origin_id;
        for (j=0;j<origin_count && origins[j]!=origin;j++) {}
        if (j==origin_count) origins[origin_count++]=origin;
    }
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    CHECK(open_module(path,source,&m) == 0);
    native = xxsym_query_native_state(m,source);
    actual.module=m;
    filter.struct_size=sizeof(filter);
    /* Each failure occurs on the same cold module, then a later call retries. */
    stop_after=1; polls=0; filter.cancel=cancel;
    CHECK(xxsym_module_get_inline_instances(m,origins[0],&filter,collect,&actual) == XXSYM_E_CANCELLED);
    CHECK(actual.count==0);
    stop_after=12; polls=0;
    CHECK(xxsym_module_get_inline_instances(m,origins[0],&filter,collect,&actual) == XXSYM_E_CANCELLED);
    CHECK(actual.count==0 && polls==stop_after);
    filter.cancel=NULL;
    {
        size_t budget=native->options.max_records;
        native->options.max_records=1;
        CHECK(xxsym_module_get_inline_instances(m,origins[0],NULL,collect,&actual) == XXSYM_E_LIMIT);
        CHECK(actual.count==0);
        native->options.max_records=budget;
    }
    for (i=0;i<origin_count;i++)
    {
        size_t wanted=0;
        actual.count=0;
        CHECK(xxsym_module_get_inline_instances(m,origins[i],NULL,collect,&actual) == XXSYM_OK);
        for (j=0;j<expected.count;j++) if (expected.frames[j].origin_id==origins[i])
        {
            ++wanted;
            CHECK(contains(&actual,expected.frames[j].inline_id));
        }
        CHECK(actual.count==wanted);
        total+=actual.count;
        for (j=0;j<actual.count;j++)
        {
            xxsym_inline_frame_ex *f=&actual.frames[j];
            all.frames[all.count++]=*f;
            nested+=f->depth>1;
            if (dump)
            {
                xxsym_func_info physical;
                { xxsym_status ps=xxsym_module_get_func_by_id(m,f->function_id,&physical);
                  if (ps) fprintf(stderr,"physical id=%" PRIx64 " status=%u\n",f->function_id,(unsigned)ps);
                  CHECK(ps==XXSYM_OK); }
                printf("I\t%" PRIx64 "\t%" PRIx64 "\t%s\t%s\t%u\t%" PRIx64 "\t",f->inline_id,f->origin_id,
                       physical.symbol.raw_name ? physical.symbol.raw_name : physical.symbol.name,
                       f->function_name ? f->function_name : "",f->depth,f->entry_rva);
                { size_t k; for(k=0;k<f->range_count;k++) printf("%s%" PRIx64 "-%" PRIx64,k?",":"",f->ranges[k].start_rva,f->ranges[k].end_rva); }
                printf("\t%" PRIx64 "\n",f->parent_id);
            }
        }
        if (actual.frames[0].origin_function_id)
        {
            ++aliases;
            actual.count=0;
            CHECK(xxsym_module_get_inline_instances(m,actual.frames[0].origin_function_id,NULL,collect,&actual)==XXSYM_OK);
            CHECK(actual.count==wanted);
            for (j=0;j<expected.count;j++) if (expected.frames[j].origin_id==origins[i])
                CHECK(contains(&actual,expected.frames[j].inline_id));
        }
    }
    CHECK(total==expected.count);
    if (fixture)
    {
        xxsym_symbol_info symbol;
        CHECK(total==8 && origin_count==2 && nested==2 && aliases>0);
        actual.count=0;
        CHECK(xxsym_module_resolve_name(m,"never_inlined",XXSYM_MATCH_EXACT,&symbol)==XXSYM_OK);
        CHECK(xxsym_module_get_inline_instances(m,symbol.id,NULL,collect,&actual)==XXSYM_OK && actual.count==0);
    }
    /* Every byte of every physical function containing an instance. */
    for (i=0;i<native->count;i++)
    {
        const xxsym_s_record *r=&native->records[i];
        uint64_t pc;
        bool used=false;
        if (!(r->symbol.kind & XXSYM_SYM_FUNCTION)) continue;
        for(j=0;j<all.count;j++) if(all.frames[j].function_id==r->symbol.id) used=true;
        if(!used) continue;
        for(pc=r->symbol.rva;pc-r->symbol.rva<r->symbol.size;pc++)
        {
            xxsym_inline_frame_ex frames[260];
            xxsym_inline_stack_ex stack={0};
            xxsym_status st;
            stack.struct_size=sizeof(stack); stack.frame_struct_size=sizeof(frames[0]);
            stack.frames=frames; stack.capacity=260;
            st=xxsym_module_get_inline_frames(m,pc,0,&stack);
            CHECK(st==XXSYM_OK || (minimum==303 && st==XXSYM_E_BAD_FORMAT));
            if(st) continue;
            for(j=0;j<stack.count;j++) if(frames[j].inlined)
            {
                CHECK(contains(&all,frames[j].inline_id)); ++pc_checks;
            }
        }
    }
    actual.count=0;
    if(all.frames[0].range_count)
    {
        xxsym_inline_frame_ex first=all.frames[0];
        filter.has_range=true; filter.range=first.ranges[0];
        CHECK(xxsym_module_get_inline_instances(m,first.origin_id,&filter,collect,&actual)==XXSYM_OK && contains(&actual,first.inline_id));
        actual.count=0; filter.range.end_rva=filter.range.start_rva;
        CHECK(xxsym_module_get_inline_instances(m,first.origin_id,&filter,collect,&actual)==XXSYM_OK && actual.count==0);
        filter.has_range=false;
    }
    filter.limit=1; filter.pattern="ignored_pattern"; filter.kind_mask=XXSYM_SYM_DATA;
    CHECK(xxsym_module_get_inline_instances(m,origins[0],&filter,collect,&actual)==XXSYM_OK && actual.count==1);
    actual.count=0; actual.error=XXSYM_E_END;
    CHECK(xxsym_module_get_inline_instances(m,origins[0],NULL,collect,&actual)==XXSYM_OK && actual.count==1);
    actual.count=0; actual.error=XXSYM_E_IO;
    CHECK(xxsym_module_get_inline_instances(m,origins[0],NULL,collect,&actual)==XXSYM_E_IO && actual.count==1);
    actual.count=0; actual.error=XXSYM_OK; filter.limit=0;
    CHECK(xxsym_module_get_inline_instances(m,0,NULL,collect,&actual)==XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_inline_instances(m,UINT64_MAX,NULL,collect,&actual)==XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_get_inline_instances(m,all.frames[0].inline_id,NULL,collect,&actual)==XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_inline_instances(m,XXSYM_MAKE_ID(XXSYM_SOURCE_PORTABLE_PDB,1),NULL,collect,&actual)==XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_get_inline_instances(m,XXSYM_MAKE_ID(source,UINT64_C(0x1fffffffffffff)),NULL,collect,&actual)==XXSYM_E_NOT_FOUND);
    filter.struct_size--;
    CHECK(xxsym_module_get_inline_instances(m,origins[0],&filter,collect,&actual)==XXSYM_E_INVALID_ARGUMENT);
    filter.struct_size++;
    filter.has_range=true; filter.range.start_rva=2; filter.range.end_rva=1;
    CHECK(xxsym_module_get_inline_instances(m,origins[0],&filter,collect,&actual)==XXSYM_E_INVALID_ARGUMENT);
    info.struct_size=sizeof(info);
    CHECK(xxsym_module_get_info(m,&info)==XXSYM_OK);
    {
        xxsym_space *space=NULL;
        xxsym_mapping_id a,b;
        uint64_t base=UINT64_C(0x10000000), base2=UINT64_C(0x20000000);
        xxsym_inline_frame_ex first=all.frames[0];
        size_t wanted=0;
        for(j=0;j<all.count;j++) if(all.frames[j].origin_id==first.origin_id) ++wanted;
        CHECK(xxsym_space_create(&space)==XXSYM_OK);
        CHECK(xxsym_space_add_module(space,m,base,info.image_size,NULL,&a)==XXSYM_OK);
        CHECK(xxsym_space_add_module(space,m,base2,info.image_size,NULL,&b)==XXSYM_OK);
        actual.space=space; actual.mapping=a; actual.count=0;
        CHECK(xxsym_space_get_inline_instances(space,a,first.origin_id,NULL,collect,&actual)==XXSYM_OK && actual.count==wanted);
        {
            xxsym_inline_frame_ex at_a=actual.frames[0];
            actual.mapping=b; actual.count=0;
            CHECK(xxsym_space_get_inline_instances(space,b,first.origin_id,NULL,collect,&actual)==XXSYM_OK && actual.count==wanted);
            CHECK(actual.frames[0].inline_id==at_a.inline_id && actual.frames[0].ranges==at_a.ranges &&
                  actual.frames[0].entry_rva==at_a.entry_rva);
            if(at_a.call_line.range.end_rva>at_a.call_line.range.start_rva)
                CHECK(actual.frames[0].call_line.start_va-at_a.call_line.start_va==base2-base);
        }
        CHECK(xxsym_space_rebase_module(space,a,base+0x100000)==XXSYM_OK);
        base+=0x100000; actual.mapping=a;
        if(first.range_count)
        {
            filter.range.start_rva=base+first.ranges[0].start_rva;
            filter.range.end_rva=filter.range.start_rva+1;
            actual.count=0;
            CHECK(xxsym_space_get_inline_instances(space,a,first.origin_id,&filter,collect,&actual)==XXSYM_OK);
            CHECK(contains(&actual,first.inline_id));
            filter.range.start_rva=base-1; filter.range.end_rva=base+info.image_size+1; actual.count=0;
            CHECK(xxsym_space_get_inline_instances(space,a,first.origin_id,&filter,collect,&actual)==XXSYM_OK && actual.count==wanted);
        }
        filter.range.start_rva=base-2; filter.range.end_rva=base-1; actual.count=0;
        CHECK(xxsym_space_get_inline_instances(space,a,first.origin_id,&filter,collect,&actual)==XXSYM_OK && actual.count==0);
        filter.range.start_rva=filter.range.end_rva=base;
        CHECK(xxsym_space_get_inline_instances(space,a,first.origin_id,&filter,collect,&actual)==XXSYM_OK && actual.count==0);
        CHECK(xxsym_space_unload_module(space,a)==XXSYM_OK);
        CHECK(xxsym_space_get_inline_instances(space,a,first.origin_id,NULL,collect,&actual)==XXSYM_E_NOT_FOUND);
        CHECK(xxsym_space_get_inline_instances(space,0,first.origin_id,NULL,collect,&actual)==XXSYM_E_NOT_FOUND);
        CHECK(xxsym_space_release(space)==XXSYM_OK);
    }
    CHECK(xxsym_module_release(m)==XXSYM_OK);
    free(expected.frames); free(actual.frames); free(all.frames); free(origins);
    printf("INLINE_INSTANCES: source=%u instances=%zu origins=%zu nested=%zu checks=%zu pc_memberships=%zu equality=all function_aliases=%zu\n",
           (unsigned)source,total,origin_count,nested,checks,pc_checks,aliases);
    return 0;
}
#ifdef INLINE_OOM
static int package_open(const char *path, bool memory)
{
    size_t nth, failures=0, degraded=0, allocations=0;
    ptrdiff_t live;
    oom_test_arm(0);
    live=oom_test_live();
    for(nth=memory ? 0 : 1;nth<10000;nth++)
    {
        xxsym_module *m=NULL;
        xxsym_module_options options;
        xxsym_status st;
        size_t injected, bytes, large, parses;
        CHECK(xxsym_module_default_options(&options)==XXSYM_OK);
        options.source_mask=1u<<XXSYM_SOURCE_DWARF;
        options.enable_symtab_fallback=false;
        oom_test_arm(nth);
        st=xxsym_module_open_file(path,&options,&m);
        injected=oom_test_injected(); allocations=oom_test_count();
        bytes=oom_test_bytes(); large=oom_test_large(); parses=oom_test_line_parses();
        oom_test_arm(0);
        if(injected)
        {
            if(st!=XXSYM_E_OUT_OF_MEMORY && st!=XXSYM_OK)
                fprintf(stderr,"PACKAGE_OOM nth=%zu status=%u\n",nth,(unsigned)st);
            CHECK(st==XXSYM_E_OUT_OF_MEMORY);
            failures+=st==XXSYM_E_OUT_OF_MEMORY; degraded+=st==XXSYM_OK;
        }
        else CHECK(st==XXSYM_OK);
        if(m) CHECK(xxsym_module_release(m)==XXSYM_OK);
        CHECK(oom_test_live()==live);
        CHECK(xxsym_module_open_file(path,&options,&m)==XXSYM_OK);
        CHECK(xxsym_module_release(m)==XXSYM_OK && oom_test_live()==live);
        if(memory)
        {
            CHECK(large<=3 && parses<=1);
            printf("DWP_MEMORY: CUs=200 pool_bytes=2097152 allocations=%zu requested_bytes=%zu large_allocations=%zu line_parses=%zu leaks=0\n",allocations,bytes,large,parses);
            return 0;
        }
        if(!injected) break;
    }
    CHECK(failures && nth<10000);
    printf("PACKAGE_OPEN_OOM: failures=%zu documented_optional_degrades=%zu allocations=%zu leaks=0 retry=complete\n",failures,degraded,allocations);
    return 0;
}
static bool callback_allocation_failure(void *user)
{
    size_t *called=user;
    void *p;
    if ((*called)++) return false;
    oom_test_arm(1);
    p=xx_mem_alloc(32);
    if (p) xx_mem_free(p);
    *called += oom_test_injected() ? 1000 : 0;
    oom_test_arm(0);
    return false;
}
static bool callback_reader_failure(const xx_pd_struct *pd, void *user)
{
    (void)pd;
    return callback_allocation_failure(user);
}
static int callback_oom(const char *path)
{
    xxsym_module_options options;
    xxsym_module *m=NULL;
    size_t called=0;
    ptrdiff_t live;
    xx_dwarf *reader;
    xx_dwarf_open_status status;
    xx_pd_struct pd=xx_pd_init();
    xx_pd_observer previous;
    xx_io_device *device;
    oom_test_arm(0); live=oom_test_live();
    CHECK(xxsym_module_default_options(&options)==XXSYM_OK);
    options.source_mask=1u<<XXSYM_SOURCE_DWARF;
    options.enable_symtab_fallback=false;
    CHECK(xxsym_module_open_file(path,&options,&m)==XXSYM_E_BAD_FORMAT && !m);
    options.cancel=callback_allocation_failure; options.user=&called;
    CHECK(xxsym_module_open_file(path,&options,&m)==XXSYM_E_BAD_FORMAT && !m && called>=1000);
    CHECK(oom_test_live()==live);
    /* A progress observer's failed allocation must not discard a good reader. */
    device=xx_io_file_open(path,"rb"); CHECK(device!=NULL);
    called=0;
    previous=xx_pd_set_observer(&pd,callback_reader_failure,&called);
    reader=xx_dwarf_open_fat_slice_checked(device,0,&pd,&status);
    xx_pd_set_observer(previous.progress,previous.callback,previous.user_data);
    CHECK(reader && status==XX_DWARF_OPEN_OK && called>=1000);
    xx_dwarf_free(reader); xx_io_close(device);
    CHECK(oom_test_live()==live);
    printf("CALLBACK_OOM: corrupt_loose=BAD_FORMAT good_reader=OK callback_allocation_failed=1 leaks=0\n");
    return 0;
}
static int oom(const char *path, xxsym_source source)
{
    size_t nth, failures=0, allocations=0;
    for(nth=1;nth<10000;nth++)
    {
        xxsym_module *m=NULL;
        instances expected={0}, actual={0};
        xxsym_s_native *native;
        xxsym_symbol_id origin;
        xxsym_status st;
        size_t injected;
        oom_test_arm(0);
        CHECK(open_module(path,source,&m)==0);
        expected.frames=calloc(CAP,sizeof(*expected.frames)); actual.frames=calloc(CAP,sizeof(*actual.frames));
        CHECK(expected.frames && actual.frames);
        native=xxsym_query_native_state(m,source);
        CHECK(native->all_inline_instances(native,NULL,collect,&expected)==XXSYM_OK && expected.count>0);
        origin=expected.frames[0].origin_id;
        /* Warm record caches, close, then inject into discovery and index on
         * a fresh module. The expected origin remains a stable module ID. */
        CHECK(xxsym_module_release(m)==XXSYM_OK);
        CHECK(open_module(path,source,&m)==0);
        actual.module=m;
        oom_test_arm(nth);
        st=xxsym_module_get_inline_instances(m,origin,NULL,collect,&actual);
        injected=oom_test_injected(); allocations=oom_test_count();
        oom_test_arm(0);
        if(injected)
        {
            CHECK(st==XXSYM_E_OUT_OF_MEMORY && actual.count==0); ++failures;
            CHECK(xxsym_module_get_inline_instances(m,origin,NULL,collect,&actual)==XXSYM_OK);
        }
        else CHECK(st==XXSYM_OK);
        {
            size_t i,wanted=0;
            for(i=0;i<expected.count;i++) if(expected.frames[i].origin_id==origin) ++wanted;
            CHECK(actual.count==wanted);
        }
        CHECK(xxsym_module_release(m)==XXSYM_OK);
        free(expected.frames); free(actual.frames);
        if(!injected) break;
    }
    CHECK(failures>0 && nth<10000);
    printf("INLINE_INSTANCES_OOM: source=%u failures=%zu allocations=%zu retry=complete partial_callbacks=0\n",(unsigned)source,failures,allocations);
    return 0;
}
#endif
static int capability(const char *path, xxsym_source source)
{
    xxsym_module *m=NULL;
    instances actual={0};
    actual.frames=calloc(1,sizeof(*actual.frames));
    CHECK(actual.frames!=NULL);
    CHECK(open_module(path,source,&m)==0);
    CHECK(xxsym_module_get_inline_instances(m,XXSYM_MAKE_ID(source,1),NULL,collect,&actual)==XXSYM_E_NOT_IMPLEMENTED);
    CHECK(actual.count==0);
    CHECK(xxsym_module_release(m)==XXSYM_OK);
    free(actual.frames);
    puts("INLINE_CAPABILITY: loaded provider without inline data returns NOT_IMPLEMENTED");
    return 0;
}

int main(int argc,char **argv)
{
    xxsym_source source;
    CHECK(argc>=4);
    source=!strcmp(argv[2],"pdb") ? XXSYM_SOURCE_PDB : XXSYM_SOURCE_DWARF;
    if(!strcmp(argv[1],"portable")) return capability(argv[3],XXSYM_SOURCE_PORTABLE_PDB);
    if(!strcmp(argv[1],"symtab")) return capability(argv[3],XXSYM_SOURCE_SYMTAB);
#ifdef INLINE_OOM
    if(!strcmp(argv[1],"oom")) return oom(argv[3],source);
    if(!strcmp(argv[1],"callback-oom")) return callback_oom(argv[3]);
    if(!strcmp(argv[1],"package-oom")) return package_open(argv[3],false);
    if(!strcmp(argv[1],"package-memory")) return package_open(argv[3],true);
#endif
    return one(argv[3],source,!strcmp(argv[1],"fixture"),!strcmp(argv[1],"dump"),argc>4 ? (size_t)strtoul(argv[4],NULL,10) : 1);
}
