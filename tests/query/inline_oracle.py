# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Compare the query library's inline frames of a DWARF fixture with binutils.

python -I inline_oracle.py <xxsymbols_inline_frames.exe> <fixture.dll> <addr2line.exe> <objdump.exe>

Two independent readers of the same DWARF:
* addr2line -i -f: for every code address of the fixture functions, the inline
  stack (function names and line numbers, innermost first). Equal stacks at
  every address also prove that the instance ranges agree.
* objdump --dwarf=info,Ranges: every DW_TAG_inlined_subroutine with its origin
  name, call line/column, entry pc, its low/high pc or its range list (merged)
  and the names of its own parameters and variables. objdump lists every
  .debug_ranges list but only the first .debug_rnglists list, so DWARF 5 lists
  are decoded here from the section bytes (DW_RLE_* entries).
The dump is also checked against itself: an instance is in the stack at an
address exactly when one of its ranges holds that address.
"""
import re
import struct
import subprocess
import sys


def run(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=600)
    if result.returncode:
        sys.stderr.write(result.stdout[-2000:] + result.stderr[-2000:])
        raise SystemExit('%s exited with %d' % (args[0], result.returncode))
    return result.stdout


def parse_dump(text):
    stacks, instances = {}, []
    for line in text.splitlines():
        cells = line.split('\t')
        if cells[0] == 'A':
            frames = []
            for cell in cells[2:]:
                name, number, frame_id = cell.rsplit(':', 2)
                frames.append((name, int(number), int(frame_id, 16)))
            stacks[int(cells[1], 16)] = frames
        elif cells[0] == 'I':
            ranges = [tuple(int(x, 16) for x in item.split('-')) for item in cells[6].split(',') if item]
            names = sorted(x for x in cells[7].split(',') if x)
            instances.append(dict(id=int(cells[1], 16), name=cells[2], call_line=int(cells[3]), call_column=int(cells[4]),
                                  entry=int(cells[5], 16), ranges=ranges, variables=names, depth=int(cells[8])))
    return stacks, instances


def addr2line_stacks(tool, image, addresses):
    stacks = {}
    for start in range(0, len(addresses), 400):
        chunk = addresses[start:start + 400]
        lines = run([tool, '-e', image, '-f', '-i', '-a'] + ['0x%x' % a for a in chunk]).splitlines()
        current = None
        i = 0
        while i < len(lines):
            if re.fullmatch(r'0x[0-9a-fA-F]+', lines[i].strip()):
                current = int(lines[i].strip(), 16)
                stacks[current] = []
                i += 1
                continue
            name = lines[i].strip()
            where = lines[i + 1].strip() if i + 1 < len(lines) else ''
            match = re.search(r':(\d+|\?)(?: \(discriminator \d+\))?$', where)
            number = int(match.group(1)) if match and match.group(1) != '?' else 0
            stacks[current].append((name, number))
            i += 2
    return stacks


def merged(ranges):
    result = []
    for low, high in sorted(r for r in ranges if r[1] > r[0]):
        if result and low <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], high))
        else:
            result.append((low, high))
    return result


def objdump_range_lists(tool, image):
    """List offset -> [(begin, end)] from objdump's text. A DWARF 4 line
    repeats its list's offset; a DWARF 5 line shows the entry's own offset, so
    there a list starts after a table header or the previous end of list."""
    lists = {}
    current = None
    modern = False
    for line in run([tool, '--dwarf=Ranges', image]).splitlines():
        if '.debug_rnglists' in line:
            modern = True
        entry = re.match(r'\s*([0-9a-f]{8}) ([0-9a-f]{8,16}) ([0-9a-f]{8,16})\s*$', line)
        if entry:
            offset = int(entry.group(1), 16)
            if not modern:
                current = offset
            elif current is None:
                current = offset
            lists.setdefault(current, []).append((int(entry.group(2), 16), int(entry.group(3), 16)))
        elif modern and ('End of list' in line or 'Offset:' in line):
            current = None
    return lists


def pe_section(image, wanted):
    data = open(image, 'rb').read()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    symbols, symbol_count = struct.unpack_from('<II', data, pe + 12)
    optional = struct.unpack_from('<H', data, pe + 20)[0]
    strings = symbols + symbol_count * 18
    for index in range(count):
        at = pe + 24 + optional + index * 40
        name = data[at:at + 8].rstrip(b'\0').decode('latin-1')
        if name.startswith('/'):
            start = strings + int(name[1:])
            name = data[start:data.index(b'\0', start)].decode('latin-1')
        virtual_size, _, raw_size, raw_offset = struct.unpack_from('<IIII', data, at + 8)
        if name == wanted:
            return data[raw_offset:raw_offset + (min(virtual_size, raw_size) if virtual_size else raw_size)]
    return b''


def rnglist(section, offset, base):
    """One DWARF 5 range list of 8-byte addresses; index forms are not used
    by this fixture and end the decoding."""

    def uleb(at):
        value = shift = 0
        while True:
            byte = section[at]
            at += 1
            value |= (byte & 127) << shift
            shift += 7
            if not byte & 128:
                return value, at

    result = []
    at = offset
    while at < len(section):
        kind = section[at]
        at += 1
        if kind == 0:
            return result
        if kind == 4:
            low, at = uleb(at)
            high, at = uleb(at)
            result.append((base + low, base + high))
        elif kind == 5:
            base = struct.unpack_from('<Q', section, at)[0]
            at += 8
        elif kind == 6:
            result.append(struct.unpack_from('<QQ', section, at))
            at += 16
        elif kind == 7:
            low = struct.unpack_from('<Q', section, at)[0]
            length, at = uleb(at + 8)
            result.append((low, low + length))
        else:
            return None
    return None


def objdump_instances(tool, image):
    """DIE tree from objdump's text: offset, depth, tag and raw attributes."""
    rnglists = pe_section(image, '.debug_rnglists')
    lists = objdump_range_lists(tool, image)
    unit_base = 0
    dies = []
    by_offset = {}
    die = None
    for line in run([tool, '--dwarf=info', image]).splitlines():
        head = re.match(r'\s*<(\d+)><([0-9a-f]+)>: Abbrev Number: (\d+)(?: \((DW_TAG_\w+)\))?', line)
        if head:
            die = dict(depth=int(head.group(1)), offset=int(head.group(2), 16), tag=head.group(4) or '', attrs={})
            dies.append(die)
            by_offset[die['offset']] = die
            continue
        attr = re.match(r'\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s*(.*)$', line)
        if attr and die is not None:
            die['attrs'][attr.group(1)] = attr.group(2).strip()

    def reference(text):
        match = re.search(r'<0x([0-9a-f]+)>', text or '')
        return by_offset.get(int(match.group(1), 16)) if match else None

    def name_of(d, guard=0):
        while d is not None and guard < 16:
            if 'DW_AT_name' in d['attrs']:
                return d['attrs']['DW_AT_name'].split(':')[-1].strip()
            d = reference(d['attrs'].get('DW_AT_abstract_origin') or d['attrs'].get('DW_AT_specification'))
            guard += 1
        return ''

    def number(text):
        text = (text or '0').split()[0]
        return int(text, 16) if text.startswith('0x') else int(text)

    result = []
    for index, d in enumerate(dies):
        if d['tag'] == 'DW_TAG_compile_unit':
            unit_base = number(d['attrs'].get('DW_AT_low_pc'))
        if d['tag'] != 'DW_TAG_inlined_subroutine':
            continue
        variables = []
        nested = None
        for child in dies[index + 1:]:
            if child['depth'] <= d['depth']:
                break
            if nested is not None and child['depth'] > nested:
                continue
            nested = None
            if child['tag'] in ('DW_TAG_inlined_subroutine', 'DW_TAG_subprogram'):
                nested = child['depth']
            elif child['tag'] in ('DW_TAG_formal_parameter', 'DW_TAG_variable', 'DW_TAG_constant'):
                variables.append(name_of(child))
        item = dict(name=name_of(d), call_line=number(d['attrs'].get('DW_AT_call_line')),
                    call_column=number(d['attrs'].get('DW_AT_call_column')), variables=sorted(variables), ranges=None,
                    entry=None)
        if 'DW_AT_entry_pc' in d['attrs']:
            item['entry'] = number(d['attrs']['DW_AT_entry_pc'])
        if 'DW_AT_low_pc' in d['attrs'] and 'DW_AT_high_pc' in d['attrs']:
            low = number(d['attrs']['DW_AT_low_pc'])
            item['ranges'] = [(low, low + number(d['attrs']['DW_AT_high_pc']))]
            if item['entry'] is None:
                item['entry'] = low
        elif 'DW_AT_ranges' in d['attrs']:
            offset = number(d['attrs']['DW_AT_ranges'])
            listed = rnglist(rnglists, offset, unit_base) if rnglists else lists.get(offset)
            if listed is not None:
                item['ranges'] = merged(listed)
                item['listed'] = len(listed)
        result.append(item)
    return result


def main():
    exe, image, addr2line, objdump = sys.argv[1:5]
    stacks, instances = parse_dump(run([exe, 'dump', image]))
    theirs = addr2line_stacks(addr2line, image, sorted(stacks))
    equal = frames = inline_addresses = 0
    members = {}
    for address in sorted(stacks):
        ours = [(name, number) for name, number, _ in stacks[address]]
        for _, _, frame_id in stacks[address]:
            members.setdefault(frame_id, set()).add(address)
        other = theirs.get(address, [])
        frames += len(ours)
        inline_addresses += len(ours) > 1
        if ours == other:
            equal += 1
        elif len(sys.argv) > 5:
            print('0x%x ours %r addr2line %r' % (address, ours, other))
    listed = objdump_instances(objdump, image)
    matched = entries = ranges = variables = consistent = range_lists = multi = 0
    remaining = list(listed)
    for item in instances:
        inside = {a for a in stacks if any(low <= a < high for low, high in item['ranges'])}
        consistent += inside == members.get(item['id'], set()) and bool(inside)
        multi += len(item['ranges']) > 1
        candidates = [x for x in remaining if x['name'] == item['name'] and x['call_line'] == item['call_line'] and
                      x['call_column'] == item['call_column'] and (x['entry'] is None or x['entry'] == item['entry'])]
        if not candidates:
            print('no objdump instance for', item)
            continue
        found = candidates[0]
        remaining.remove(found)
        matched += 1
        entries += found['entry'] == item['entry']
        ranges += found['ranges'] == item['ranges']
        range_lists += 'listed' in found
        if found['ranges'] != item['ranges']:
            print('ranges of %s: ours %r objdump %r' % (item['name'], item['ranges'], found['ranges']))
        variables += found['variables'] == item['variables']
        if found['variables'] != item['variables']:
            print('variables of %s: ours %r objdump %r' % (item['name'], item['variables'], found['variables']))
    # Instances objdump lists inside the dumped functions must all be reported.
    names = {x['name'] for x in instances}
    missed = [x for x in remaining if x['name'] in names]
    print('BINUTILS_INLINE: addresses=%d stacks_equal=%d inline_addresses=%d frames=%d instances=%d objdump_instances=%d '
          'matched=%d entry_equal=%d ranges_equal=%d from_range_lists=%d multi_range=%d range_membership_consistent=%d '
          'variable_sets_equal=%d unreported=%d' %
          (len(stacks), equal, inline_addresses, frames, len(instances), len(listed), matched, entries, ranges, range_lists,
           multi, consistent, variables, len(missed)))
    ok = (stacks and equal == len(stacks) and inline_addresses and instances and matched == len(instances) and
          entries == matched and ranges == matched and variables == matched and consistent == len(instances) and
          not missed)
    print('BINUTILS_INLINE_OK' if ok else 'BINUTILS_INLINE_FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
