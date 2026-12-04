/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Exercise the private inheritance walks directly: native layout of a
 * fabricated 2^64-path graph would obscure the traversal being tested.
 */
#include "../src/ctype/xxsym_ctype_header.c"
#include <time.h>

#define CHECK(value) do { if (!(value)) { fprintf(stderr, "ctype walk: line %d: %s\n", __LINE__, #value); return 1; } } while (0)

int main(void)
{
    cc_udt nodes[130] = {0};
    cc_udt *links[129][2] = {0};
    cc_gen gen = {0};
    cc_vfn method = {0};
    clock_t started = clock();
    size_t i;
    unsigned repeat;
    gen.udts = nodes;
    gen.udt_count = 130;
    for (i = 0; i < 127; i++) {
        size_t next = i ? ((i - 1) / 2 + 1) * 2 + 1 : 1;
        links[i][0] = &nodes[next];
        links[i][1] = &nodes[next + 1];
        nodes[i].bases = links[i];
        nodes[i].base_count = 2;
    }
    for (repeat = 0; repeat < 100; repeat++) {
        CHECK(!find_vfn(&gen, &nodes[0], "missing()"));
        CHECK(!derives_from(&gen, &nodes[0], &nodes[129]));
    }
    method.key = "found()";
    method.ret = "void";
    nodes[127].vfns = &method;
    nodes[127].vfn_count = 1;
    CHECK(find_vfn(&gen, &nodes[0], "found()") == &method);
    CHECK(derives_from(&gen, &nodes[0], &nodes[127]));
    CHECK(derives_from(&gen, &nodes[0], &nodes[0]));
    /* A cycle terminates; epoch wrap clears memo state. */
    nodes[128].bases = links[128];
    nodes[128].base_count = 1;
    links[128][0] = &nodes[0];
    CHECK(!find_vfn(&gen, &nodes[0], "missing()"));
    gen.walk_generation = UINT64_MAX;
    CHECK(!derives_from(&gen, &nodes[0], &nodes[129]));
    /* Reach a shared node first at the depth limit, then at depth 1: the
     * latter path must still be explored to find its child at depth 2. */
    nodes[0].bases[1] = &nodes[127];
    nodes[127].vfn_count = 0;
    nodes[127].bases = links[127];
    nodes[127].base_count = 1;
    links[127][0] = &nodes[129];
    nodes[129].vfns = &method;
    nodes[129].vfn_count = 1;
    CHECK(find_vfn(&gen, &nodes[0], "found()") == &method);
    CHECK(derives_from(&gen, &nodes[0], &nodes[129]));
    CHECK(add_u64_sat(UINT64_MAX - 2, 8) == UINT64_MAX);
    CHECK(align_up_u64(UINT64_MAX - 1, 8) == UINT64_MAX);
    printf("ctype walk: depth-64 diamond (129 nodes), missing/found methods and bases, cycles, shorter paths and epoch wrap passed (%.3f s)\n",
           (double)(clock() - started) / CLOCKS_PER_SEC);
    return 0;
}
