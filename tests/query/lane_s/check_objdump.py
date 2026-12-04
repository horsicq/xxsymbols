# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Compare objdump -t defined names/addresses in the same scope as nm."""
import collections
import json
from pathlib import Path
import re
import struct

from investigate import OUT, recs
from compare_oracles import nm_record


def coff_sections(path):
    data = Path(path).read_bytes()
    offset = 0
    if data[:2] == b'MZ':
        offset = struct.unpack_from('<I', data, 0x3c)[0] + 4
    if len(data) < offset + 20:
        return {}
    machine, count = struct.unpack_from('<HH', data, offset)
    if machine not in (0x14c, 0x8664, 0x1c0, 0x1c4, 0xaa64):
        return {}
    optional_size = struct.unpack_from('<H', data, offset + 16)[0]
    start = offset + 20 + optional_size
    return {i + 1: struct.unpack_from('<I', data, start + i * 40 + 12)[0] for i in range(count)}


def allocated_elf_sections(path):
    data = Path(path).read_bytes()
    if data[:4] != b'\x7fELF':
        return None
    wide = data[4] == 2
    endian = '<' if data[5] == 1 else '>'
    number = lambda offset, form: struct.unpack_from(endian + form, data, offset)[0]
    start = number(40 if wide else 32, 'Q' if wide else 'I')
    stride = number(58 if wide else 46, 'H')
    count = number(60 if wide else 48, 'H')
    names = number(62 if wide else 50, 'H')
    name_section = start + names * stride
    strings = number(name_section + (24 if wide else 16), 'Q' if wide else 'I')
    result = set()
    for i in range(count):
        section = start + i * stride
        flags = number(section + 8, 'Q' if wide else 'I')
        if flags & 2:
            name_offset = strings + number(section, 'I')
            result.add(data[name_offset:data.index(0, name_offset)].decode('utf-8'))
    return result


def main():
    evidence = OUT / 'final-oracles'
    rows = json.loads((OUT / 'final-oracles-symtab.json').read_text())['rows']
    results = []
    totals = collections.Counter()
    for row in rows:
        ident = row['id']
        dump = (evidence / f'symtab-{ident}-provider.tsv').read_text(encoding='utf-8')
        meta = recs(dump, 'M')
        if not meta:
            raise RuntimeError(('provider failed', ident))
        base = int(meta[0][1], 16)
        actual = {(symbol[4], int(symbol[1], 16) + base) for symbol in recs(dump, 'S')}
        eligible = set()
        for line in (evidence / f'symtab-{ident}-nm.txt').read_text(encoding='utf-8').splitlines():
            record = nm_record(line)
            if record and record[1] in 'TtDdBbRrGgSsWwVvIi':
                eligible.add(record[0])
        sections = coff_sections(row['path'])
        allocated = allocated_elf_sections(row['path'])
        compared = matched = 0
        non_native = 0
        missing = []
        for line in (evidence / f'symtab-{ident}-objdump.txt').read_text(encoding='utf-8').splitlines():
            coff = re.match(r'^\[\s*\d+\]\(sec\s+(-?\d+)\).*?0x([0-9a-fA-F]+) (.*)$', line)
            elf = re.match(r'^([0-9a-fA-F]{8,16})\s+([^\t]*?)\s+(\S+)\t([0-9a-fA-F]+) (.*)$', line)
            if coff:
                section = int(coff[1])
                if section <= 0 or section not in sections:
                    continue
                name = coff[3]
                address = int(coff[2], 16) + sections[section] + base
            elif elf:
                if elf[3] in ('*UND*', '*ABS*'):
                    continue
                name = elf[5]
                if allocated is not None and elf[3] not in allocated:
                    if name in eligible:
                        non_native += 1
                    continue
                address = int(elf[1], 16)
            else:
                continue
            if name not in eligible:
                continue
            compared += 1
            if (name, address) in actual:
                matched += 1
            elif len(missing) < 3:
                missing.append({'name': name, 'address': hex(address)})
        item = {'id': ident, 'path': row['path'], 'compared': compared, 'matched': matched, 'mismatched': compared - matched,
                'debug_section_rows_outside_native_scope': non_native, 'examples': missing}
        results.append(item)
        totals.update({key: item[key] for key in ('compared', 'matched', 'mismatched', 'debug_section_rows_outside_native_scope')})
    (OUT / 'objdump-comparison.json').write_text(json.dumps({'totals': dict(totals), 'rows': results}, indent=2), encoding='utf-8')
    print(dict(totals), flush=True)


if __name__ == '__main__':
    main()
