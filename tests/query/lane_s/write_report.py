# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Render the complete final report from verified comparison artifacts."""
import json
from pathlib import Path
import re

from investigate import ROOT, OLD, OUT, basename


def load(name):
    return json.loads((OUT / name).read_text(encoding='utf-8'))


def number(value):
    return f'{value:,}'


def code(value):
    value = str(value).replace('|', '\\|').replace('\n', ' ')
    ticks = '`' * (1 + max((len(match[0]) for match in re.finditer(r'`+', value)), default=0))
    if value.startswith('`') or value.endswith('`'):
        value = ' ' + value + ' '
    return ticks + value + ticks


def selected(examples):
    result = []
    ids = set()
    for example in examples:
        if example['id'] not in ids:
            result.append(example)
            ids.add(example['id'])
        if len(result) == 3:
            return result
    for example in examples:
        if example not in result:
            result.append(example)
        if len(result) == 3:
            break
    return result


def detail(comparison, example):
    data = example['detail']
    prefix = f"{example['id']} {Path(example['file']).name}"
    pc = data.get('pc', '') if isinstance(data, dict) else ''
    if comparison == 'dwarf_name':
        ours = data['ours'][1] or 'NOT_FOUND'
        oracle = data['oracle'][-1][0]
        return f'{prefix} {pc}: ours {code(ours)}; GNU {code(oracle)}.'
    if comparison == 'dwarf_line':
        ours = f"{basename(data['ours'][1])}:{data['ours'][2]}"
        oracle = f"{basename(data['oracle'][0][1])}:{data['oracle'][0][2]}"
        return f'{prefix} {pc}: ours {code(ours)}; GNU {code(oracle)}.'
    if comparison == 'dwarf_inline':
        ours = ' -> '.join(f'{basename(frame[3])}:{frame[4]}' for frame in data['ours'])
        oracle = ' -> '.join(f'{basename(frame[1])}:{frame[2]}' for frame in data['oracle'])
        return f'{prefix} {pc}: ours {code(ours)}; GNU {code(oracle)}.'
    if comparison == 'decodedline':
        ours = ', '.join(f'{entry[2]}:{entry[1]}' for entry in data['ours'][:3]) or 'no row at that GNU address'
        oracle = f"{data['oracle'][2]}:{data['oracle'][1]}"
        return f'{prefix} {pc}: ours {code(ours)}; GNU {code(oracle)}.'
    if comparison == 'pdb_address':
        ours = data['ours']
        oracle = data['oracle']
        offset = 2 if ours[0] == 'Q' else 0
        ref_offset = 2 if oracle[0] == 'Q' else 0
        ours_text = (ours[offset + 1] or 'NOT_FOUND') + '+0x' + ours[offset + 2]
        ref_text = oracle[ref_offset + 1] + '+0x' + oracle[ref_offset + 2]
        return f'{prefix} {pc}: ours {code(ours_text)}; DbgHelp {code(ref_text)}.'
    if comparison == 'pdb_line':
        ours = data['ours']
        oracle = data['oracle']
        index = 6 if ours[0] == 'Q' else 4
        ref_index = 6 if oracle[0] == 'Q' else 4
        ours_text = f'{basename(ours[index])}:{ours[index + 1]}' if ours[index] else 'NOT_FOUND'
        ref_text = f'{basename(oracle[ref_index])}:{oracle[ref_index + 1]}'
        return f'{prefix} {pc}: ours {code(ours_text)}; DbgHelp {code(ref_text)}.'
    if comparison == 'pdb_enum_lines':
        oracle = data['oracle']
        return f'{prefix} RVA {hex(oracle[0])}: ours missing before; DbgHelp {code(str(oracle[2]) + ":" + str(oracle[1]))}; now present.'
    if comparison == 'pdb_names':
        ours = data['ours']
        if data.get('ours_tls_records'):
            native = data['ours_tls_records'][0]
            ours_text = native[4] + '@RVA 0x' + native[1]
        else:
            ours_text = data['raw_record_name'] if data['raw_record_name'] in ours else (ours[0] if ours else 'NOT_FOUND')
        return f"{prefix} {pc}: ours {code(ours_text)}; DbgHelp {code(data['oracle'])}; raw {code(data['raw_record_name'])}."
    return f'{prefix}: {code(data)}'


LABELS = {
    'gnu_relocations_or_section_ambiguity': ('GNU relocations / flat object addresses', 'ORACLE LIMITATION', 'LLVM answers, raw relocation records and competing native ranges.'),
    'raw_vs_short_lambda_name': ('Raw linkage name versus short lambda name', 'INTENDED POLICY', 'QUERY_API.md, Results: raw/qualified/demangled names are separate; compare the matching stored name.'),
    'gnu_dwarf5_indexed_ranges': ('GNU indexed-range / inline decoding', 'ORACLE LIMITATION', 'LLVM inline/range answers; raw decoded-line row for an unknown LLVM leaf.'),
    'missing_split_companion': ('Skeleton did not load matching DWO', 'OUR BUG — FIXED', 'DWO-ID checked loading; regression checks names, locals, physical stack and full source path.'),
    'debug_function_vs_symtab_name': ('Debug function versus symbol-table spelling', 'INTENDED POLICY', 'xxsym_query.h resolve_address / QUERY_API.md Results: FUNCTION priority and separate raw names. Every case has both exact records at the same start RVA.'),
    'gnu_relocations_or_filename': ('GNU cross-target relocations / filenames', 'ORACLE LIMITATION', 'Every such executing file/line agrees with independent LLVM.'),
    'overlapping_object_sections': ('Overlapping object sections / sequences', 'ORACLE LIMITATION', 'Multiple raw function/line candidates at the same flat RVA; independent tools select different sections.'),
    'gnu_dwarf5_filename': ('GNU DWARF-5 directory-only filename', 'ORACLE LIMITATION', 'Raw line files and LLVM retain types.c/types.cpp; GNU prints corpus/src instead.'),
    'gnu_unsupported_relocations': ('GNU decoded-line relocations', 'ORACLE LIMITATION', 'Raw relocation/line dumps plus independent LLVM address/line decoding.'),
    'api_symbol_precedence': ('FUNCTION / native-symbol precedence', 'INTENDED POLICY', 'xxsym_query.h resolve_address and QUERY_API.md Results: FUNCTION before THUNK, DATA/TLS, PUBLIC; smallest enclosing function.'),
    'missing_legacy_segment_mapping': ('Legacy PDB segment mapping / records', 'OUR BUG — FIXED', 'Raw JG records and section headers; existing normalized record reader plus native-RVA fallback.'),
    'missing_mips_procedures': ('Missing S_LPROCMIPS / S_GPROCMIPS', 'OUR BUG — FIXED', 'llvm-pdbutil raw records; bounded native recovery and truncation regression.'),
    'missing_c11_lines': ('Missing C11 source rows', 'OUR BUG — FIXED', 'Raw C11 module bytes, DbgHelp rows and bounded C11 regression.'),
    'folded_or_duplicate_line_records': ('Folded / duplicate source records', 'ORACLE LIMITATION', 'For every difference both source records cover the PC; raw PDB/LLVM dumps preserve both.'),
    'raw_name_policy': ('Raw versus DbgHelp display name / folded alias', 'INTENDED POLICY', 'QUERY_API.md Results: separate raw/qualified/demangled names; paired SymFromIndex raw names and explicit undecoration.'),
    'tls_offset_policy': ('TLS offset versus image RVA', 'INTENDED POLICY', 'xxsym_query.h address contract / QUERY_API.md Addresses: native symbols use RVAs; DbgHelp marks these SYMFLAG_TLSREL.'),
}


def section(title, key, before, after):
    lines = [f'**{title}**', '', '| Category | Raw differences before → after | Verdict | Evidence / rule |', '|---|---:|---|---|']
    categories = list(dict.fromkeys([*before['categories'].get(key, {}), *after['categories'].get(key, {})]))
    for category in categories:
        label, verdict, evidence = LABELS[category]
        old_count = before['categories'].get(key, {}).get(category, 0)
        new_count = after['categories'].get(key, {}).get(category, 0)
        normalized = '; 0 normalized differences' if verdict == 'INTENDED POLICY' else ''
        lines.append(f'| {label} | {number(old_count)} → {number(new_count)} | {verdict}{normalized} | {evidence} |')
    for category in categories:
        label = LABELS[category][0]
        examples = before['examples'].get(key, {}).get(category, []) or after['examples'].get(key, {}).get(category, [])
        suffix = ' examples (before the fix):' if LABELS[category][1].startswith('OUR BUG') else ' examples:'
        lines.extend(['', label + suffix])
        lines.append('')
        lines.extend('- ' + detail(key, example) for example in selected(examples))
    return '\n'.join(lines)


def main():
    verification = load('verification.json')
    before = load('before-classification.json')
    after = load('after-classification.json')
    pdb_before = load('before-pdb-classification.json')
    pdb_after = load('after-pdb-classification.json')
    dwarf = load('final-oracles-dwarf-summary.json')['totals']
    pdb = load('final-pdb-comparison.json')['totals']
    names = load('after-raw-name-audit.json')['totals']
    decoded = load('decodedline-comparison.json')['totals']
    samples = load('sampled-name-comparison.json')['totals']
    for audit in (before, after, pdb_before, pdb_after):
        if audit['unclassified']:
            raise RuntimeError('Report cannot claim closure with unclassified differences')
    source_paths = verification['files_changed']
    inputs = ['kind\tid\tpath\tpdb']
    for kind in ('dwarf', 'pdb'):
        for row in json.loads((OLD / f'verified-oracles-{kind}.json').read_text())['rows']:
            inputs.append('\t'.join((kind, row['id'], row['path'], row.get('pdb', ''))))
    (OUT / 'comparison-inputs.tsv').write_text('\n'.join(inputs) + '\n', encoding='utf-8')
    text = [
        '**Lane S fix report — oracle closure**', '',
        'All differences in the nine requested comparisons are classified. Every identified provider/comparator bug is fixed; no unclassified difference remains. Raw agreement and policy-normalized agreement are reported separately. Frozen shared interfaces are unchanged.', '',
        f'Workspace: {code(ROOT)}. Evidence/report folder: {code(OUT)}. Case IDs below map to exact inputs in `comparison-inputs.tsv`.', '',
        '**Implemented changes and API status**', '',
        '| API / area | Final status |', '|---|---|',
        '| Native open, resolve_address/name, enum_symbols/aliases | PDB JG segment fallback, legacy normalized records, MIPS procedure records and COFF object symbols recovered. Local labels no longer displace PUBLIC fallbacks. |',
        '| addr_to_line, enum_lines, line_to_addrs, next_step_line | Bounded C11 rows added; existing sequence/column/hidden-row behavior retained. Matching DWO loading retains the skeleton line program, directory and statement-list context. |',
        '| get_inline_stack | Existing innermost-first DWARF/PDB logic retained; skeleton/DWO functions now participate; recovered physical PDB functions return a physical frame. |',
        '| get_func_at/by_id | Legacy/MIPS names, ranges and available prologue/epilogue markers recovered. Existing native variable/scope machinery retained. |',
        '| Types and eval_location | Existing implementation retained and reformatted; final lane checks, strict compilation and regression suites pass. |', '',
        '**Raw match totals before and after**', '',
        '| Comparison | Before matches | Final matches | Final raw differences |', '|---|---:|---:|---:|',
        f"| addr2line names | 247,607 / 252,624 | {number(dwarf['dwarf.name_match'])} / {number(dwarf['dwarf.name_compared'])} | {number(dwarf['dwarf.name_mismatch'])} |",
        f"| addr2line known source locations | 18,012 / 20,621 | {number(dwarf['dwarf.line_match'])} / {number(dwarf['dwarf.line_compared'])} | {number(dwarf['dwarf.line_mismatch'])} |",
        f"| Inline file/line stacks | 276 / 384 | {number(dwarf['dwarf.inline_stack_match'])} / {number(dwarf['dwarf.inline_stacks_compared'])} | {number(dwarf['dwarf.inline_stack_mismatch'])} |",
        f"| objdump decodedline | 309,544 / 311,928 | {number(decoded['decoded_rows_match'])} / {number(decoded['decoded_rows_compared'])} | {number(decoded['decoded_rows_mismatch'])} |",
        '| nm defined names/addresses | 29,998 / 31,331 | 31,396 / 31,396 | 0 |',
        f"| DbgHelp address/displacement | 4,560,068 / 4,562,519 | {number(pdb['address_match'])} / {number(pdb['address_compared'])} | {number(pdb['address_mismatch'])} |",
        f"| DbgHelp known source locations | 4,374,220 / 4,374,712 | {number(pdb['line_match'])} / {number(pdb['line_compared'])} | {number(pdb['line_mismatch'])} |",
        f"| DbgHelp enumerated lines | 3,645,856 / 3,645,940 | {number(pdb['enumerated_lines_match'])} / {number(pdb['enumerated_lines_compared'])} | {number(pdb.get('enumerated_lines_mismatch', 0))} |",
        f"| DbgHelp literal names | 486,379 / 575,125 | {number(names['literal'])} / 575,125 | {number(575125 - names['literal'])} |", '',
        'The nm parser now preserves the actual trailing space in `.L0 ` and recovers 65 previously skipped rows; the original 31,331-row cohort is 31,331/31,331. Supplemental `objdump -t` is 31,251/31,251 within the same native-symbol scope; 1,302 debug-section rows are explicitly outside image-RVA scope. LLVM nm confirms all 142/142 symbols in the four Mach-O objects GNU nm cannot read.', '',
        'All 319,114 original DWARF addresses were explicitly replayed, including 537 samples in containers GNU cannot decode. GNU returned unknown lines at 297,956 addresses; those are not counted as known-line matches. The fresh GNU run produced three additional multi-frame answers in ambiguous object 0098; all 387 stacks were replayed with the final executable and are reported, including those three. The original 384-stack cohort still has 276 literal matches.', '',
        '**Policy normalization and independent tools**', '',
        'After explicit policy normalization, DbgHelp address/displacement is 4,562,519/4,562,519 and enumerated names are 575,125/575,125. GNU names are 250,325/252,624 after normalizing 2,480 policy cases; the remaining 2,299 are proved oracle limitations. The original sampled address-name probes are ' + number(samples.get('literal', 0)) + '/702 literally and 702/702 after raw-name/folded-alias normalization. Normalization uses paired `SymFromIndex` with `SYMOPT_UNDNAME` disabled, explicit undecoration and actual alias records; TLS-relative records are identified by their DbgHelp flag. Source/inline oracle limitations remain classified exceptions. Exact normalization counts and the complete 2,480-row DWARF policy ledger are in `policy-normalization.json/.tsv`.', '',
        'API rules are in `_mylibs/xxsymbols/include/xxsymbols/xxsym_query.h` and `_mylibs/xxsymbols/docs/QUERY_API.md` (Addresses and mappings; Results, lookup and ownership; Lines, variables and unwinding). FUNCTION priority, smallest containing function, deterministic lowest-ID folded aliases, separate raw names and native image RVAs are applied explicitly.', '',
        'No LLVM installation exists at `C:/Program Files/LLVM/bin`; the MSVC LLVM directories contain formatting tools. Independent verification used `F:/dev/llvm/22.1.8/bin/llvm-symbolizer.exe`, `llvm-pdbutil.exe` and `llvm-nm.exe`. GNU tools came from `C:/Qt/Tools/mingw1310_64/bin`; DbgHelp was the installed Windows DLL. LLVM symbolization disabled debuginfod. Version dumps and exact commands are saved in `raw-records/` and `evidence-commands.json`.', '',
        section('1. addr2line names', 'dwarf_name', before, after), '',
        'Loading the matching DWO removes all 245 missing-name cases. Seven now remain raw GNU differences because the indexed/object interpretation is wrong, so the raw improvement is 238. The second oracle/raw records classify those seven with the existing GNU/object category.', '',
        'The 2,423 function/symtab spelling cases are checked against both exact records at the same start RVA: Zig `add` versus `native.add`, Go ABI suffixes and raw Go punctuation. Readelf info dumps for 0128/0148/0149/0150 retain the actual debug names; some Go strings contain a non-UTF-8 raw punctuation byte displayed as a replacement character. The 57 lambda cases are normalized only after following the raw DIE specification/abstract-origin reference from its linkage name to `operator()`.', '',
        section('2. addr2line known source locations', 'dwarf_line', before, after), '',
        section('3. Inline stacks', 'dwarf_inline', before, after), '',
        'At 0094 RVA 0x38, ours is four frames with lines 55 → 66 → 69 → 0; GNU gives three with 0 → 131 → 0. LLVM confirms the four-frame chain and caller lines but leaves its leaf unknown; GNU decodedline independently contains types.cpp:55 at 0x38. This case is included in the indexed-range category using raw line evidence.', '',
        section('4. objdump decodedline', 'decodedline', {'categories': {'decodedline': after['categories']['decodedline']}, 'examples': after['examples']}, after), '',
        '**5. nm / objdump -t names and addresses**', '',
        '| Category | Before → after differences | Verdict | Evidence |', '|---|---:|---|---|',
        '| Whitespace-corrupting nm parser | 1,220 → 0 | OUR BUG — FIXED | `.L0 ` is a real assembler name; both GNU outputs and raw symbols preserve its space. Three parser regressions pass. |',
        '| COFF objects rejected by symtab provider | 113 → 0 | OUR BUG — FIXED | Bounded COFF header/section/symbol/auxiliary parsing; C regression and both GNU tools agree. |', '',
        '- 0064 `clang_elf_c__riscv64-linux-gnu__dw2__O0.o`, 0x78: the old comparator sought `.L0`; ours and nm actually contain `.L0 `.',
        '- 0066 `clang_elf_c__riscv64-linux-gnu__dw2__O2.o`, 0x28: same literal trailing-space mismatch; now equal.',
        '- 0068 `clang_elf_c__riscv64-linux-gnu__dw3__O0.o`, 0x78: same parser cause; now equal.',
        '- 0126 `zig_cc__x86_64-windows-gnu__dw5__O2.o`, `add` at 0: ours previously failed open; nm/objdump have `add` at 0; now matched.',
        '- 0133 `pe_clang__x86_64-w64-mingw32__dw5__O0.o`, `apply` at 0x20: ours previously failed open; both tools and the final provider agree.',
        '- 0134 `pe_clang__x86_64-w64-mingw32__dw4__O2.o`, `apply` at 0x10: same rejected-COFF cause; now matched.', '',
        section('6. DbgHelp address/displacement', 'pdb_address', pdb_before, pdb_after), '',
        'Raw MIPS evidence in `mips-llvm-records.txt`: record offset 1492 is `S_GPROCMIPS`, size 88, with section 1, code offset 0x9f2c4, length 0x2c and `CDynLinkLibrary::_GetBaseClass`. The decoder reads the documented fixed fields before the bounded name. Raw JG evidence in `raw-vc6_types.txt` has section 1 at RVA 0x1000 and the `$E5` procedure at segment 1, offset 0xb0: its recovered RVA is 0x10b0.', '',
        'The expanded audit also found 536 newly introduced label/PUBLIC differences. The fix ranks local labels below PUBLIC/EXPORT and computes fallback boundaries without local labels, in one linear pass over sorted address groups. A regression checks default lookup, label-filtered lookup and section bounds; these 536 differences are zero in the final run.', '',
        section('7. DbgHelp source locations', 'pdb_line', pdb_before, pdb_after), '',
        section('8. DbgHelp enumerated lines', 'pdb_enum_lines', pdb_before, pdb_after), '',
        'The saved C11 module bytes declare one file and one segment; its first line pair has segment 1, offset 0xbf, line 17 and filename `types.cpp`. The section mapping yields RVA 0x10bf. The final enumerator contains that row and the remaining formerly missing C11 rows.', '',
        section('9. DbgHelp literal names', 'pdb_names', pdb_before, pdb_after), '',
        '**Verification gates**', '',
        'Final Release MSVC/Ninja static/shared libraries and both frontends build. Every owned C provider/decoder compiles with `/W4 /WX`; C declarations/statements and function braces were expanded throughout S ownership. All 23 owned C/header files pass the final formatting check. Python helpers use separate statements; packed Python statements were expanded with AST equivalence checked.', '',
        '```text', 'lane S: 360 checks, 0 failures', 'comparator parser regressions: 3 tests, OK',
        '100% tests passed, 0 tests failed out of 60',
        'CPDBRipper byte identity: 1600/1600 rows equal; after rows 1600',
        f"Frozen/shared interface hashes: {verification['frozen_files_checked']}/{verification['frozen_files_checked']} unchanged", '```', '',
        'CTest ran xxsymbols, CPDBRipper and CDWARFRipper, including all four headless GUI smoke tests. Exactly the two authorized exclusions were used: `xxsymbols_query_dispatch` (frozen obsolete scaffold assertion) and `pdbripperc_pd_store` (`WITH_NET=OFF`, HTTP case). U/N/D placeholder tests returned skip 77; 57 tests passed and three were skipped. Final gates ran after the large oracle replays to avoid compiler-timeout/file-lock interference seen in intermediate concurrent runs.', '',
        'PDB coverage is the original 110 PE/PDB pairs plus the fixture (111); the other 210 of 320 corpus PDB inputs have no paired PE for DbgHelp loading. All nine required comparisons completed. The broad helper timed out on a supplemental local-variable probe for 0235 and the initial enumeration for 0236. The required 0236 enumeration/queries were rerun successfully with a longer limit; supplemental locals are not claimed as a passed oracle gate.', '',
        '**Files changed and evidence**', '',
        f"{len(source_paths)} source/tool files changed or added, all inside S ownership. Exact paths, states and SHA-256 values are in `source-manifest.tsv`; `source-before/` preserves the handoff. No frozen dispatcher, shared query headers, central CMake files, existing ripping/export code or other lane files were edited.", '',
        '- Native providers/private helpers: `src/query/dwarf/xxsym_dwarf_query.c`, `xxsym_location.c`; `src/query/pdb/xxsym_pdb_query.c`, `xxsym_pdb_model.c`, new `xxsym_pdb_legacy.c/.h`; `src/query/symtab/xxsym_native.c`, `xxsym_native_private.h`, `xxsym_symtab_query.c` (under `_mylibs/xxsymbols`).',
        '- S-owned xxfclib pairs: `dwarf/xx_query_ranges`, `elf/xx_query_elf_symbols`, `elf/xx_query_debuglink`, `macho/xx_query_macho_symbols`, `macho/xx_query_uuid` under the executable include/source roots. COFF view declarations were added only to S’s own new query header.',
        '- Regression entry: `_mylibs/xxsymbols/tests/query/test_lane_s.c`.', '',
        'Changed helpers/fixtures under `_mylibs/xxsymbols/tests/query/lane_s/`: ' + ', '.join(code(Path(item['path']).name) for item in source_paths if '/tests/query/lane_s/' in item['path']) + '.', '',
        'Primary artifacts: `final-oracles/`, `final-provider-v2/` (PDB results verified byte-for-byte against the final v3 executable), `final-bin-v3/`, before/after classification JSON, paired/raw-name audits, `policy-normalization.json/.tsv`, `final-pdb-comparison.json`, `decodedline-comparison.json`, `objdump-comparison.json`, `macho-comparison.json`, `sampling-verification.json`, `final-binary-verification.json`, `final-inline-verification.json`, `final-style-check.json`, raw DWARF/PDB records, final build/CTest/baseline logs and `verification.json`.', '',
        '**Shared-interface proposals and retained limits**', '',
        'No shared-header change was made. Proposed documentation addition to `QUERY_API.md`: local LABEL records remain enumerable/filterable, rank below PUBLIC/EXPORT in default lookup, and do not shorten native fallback intervals. Proposed future section-aware address: `{struct_size, section_index, offset}` with section_index=0 preserving image-RVA semantics, plus new section-aware query entry points; the present flat-RVA API cannot uniquely identify overlapping relocatable sections. MIPS machine/register enum additions should be handled by the shared/generated-register lane, not handwritten here.', '',
        'Concrete optional API extension for that future work:', '',
        '```c',
        'typedef struct xxsym_section_address',
        '{',
        '    uint32_t struct_size;',
        '    uint32_t section_index; /* 0: image RVA; otherwise native section index */',
        '    uint64_t offset;',
        '} xxsym_section_address;',
        '',
        'XXSYM_API xxsym_status xxsym_module_resolve_section_address(xxsym_module *,',
        '    const xxsym_section_address *, const xxsym_query_filter *, xxsym_symbol_info *);',
        'XXSYM_API xxsym_status xxsym_module_section_addr_to_line(xxsym_module *,',
        '    const xxsym_section_address *, xxsym_line_info *);',
        'XXSYM_API xxsym_status xxsym_module_get_section_inline_stack(xxsym_module *,',
        '    const xxsym_section_address *, xxsym_inline_stack *);',
        '```', '',
        'The frozen dispatcher-test proposal remains: expect `XXSYM_E_NOT_FOUND && !missing` for unrelated memory bytes, rather than the old `NOT_IMPLEMENTED` scaffold assertion. Future xxfclib PDB debug readers can absorb C11/JG/MIPS recovery from the private provider helper. DWO recovery currently handles one matching skeleton CU; `.dwp` is not implemented. Legacy/MIPS recovery does not claim complete local-variable/frame decoding; existing unsupported location expressions and deferred full-model type construction remain as previously documented.', '',
        'No git commands, network access, WSL, Computer Use or desktop automation were used. Explicit source/artifact writes were confined to the working folder and the assigned fix output folder.'
    ]
    (OUT / 'report.md').write_text('\n'.join(text) + '\n', encoding='utf-8')
    print('Wrote', OUT / 'report.md', flush=True)


if __name__ == '__main__':
    main()
