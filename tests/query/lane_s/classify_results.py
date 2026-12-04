# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Account for each difference with explicit predicates and saved evidence."""
import collections
import json
from pathlib import Path
import re

from investigate import OLD, OUT, basename, recs
from compare_oracles import a2l_groups, nm_record
from secondary import symbolize


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


class Audit:
    def __init__(self):
        self.categories = collections.defaultdict(collections.Counter)
        self.examples = collections.defaultdict(lambda: collections.defaultdict(list))
        self.unclassified = []

    def add(self, comparison, category, ident, path, detail):
        self.categories[comparison][category] += 1
        examples = self.examples[comparison][category]
        if len(examples) < 12 and sum(example['id'] == ident for example in examples) < 3:
            examples.append({'id': ident, 'file': path, 'detail': detail})

    def save(self, name):
        (OUT / name).write_text(json.dumps({'categories': dict(self.categories), 'examples': dict(self.examples),
                                         'unclassified': self.unclassified}, indent=2), encoding='utf-8')


def dwarf(phase, audit):
    evidence = OLD / 'verified-oracles' if phase == 'before' else OUT / 'final-oracles'
    source = OLD / 'verified-oracles-dwarf.json' if phase == 'before' else OUT / 'final-oracles-dwarf.json'
    before_differences = {row['id']: row for row in load(OUT / 'diagnosis-dwarf.json')}
    for row in load(source)['rows']:
        ident = row['id']
        dump = (evidence / f'dwarf-{ident}-provider.tsv').read_text(encoding='utf-8')
        metadata = recs(dump, 'M')
        if not metadata:
            audit.unclassified.append(('dwarf_open', ident))
            continue
        base = int(metadata[0][1], 16)
        native_functions = [symbol for symbol in recs(dump, 'S') if int(symbol[3]) & 1]
        native_lines = recs(dump, 'L')
        if phase == 'before':
            differences = before_differences.get(ident, {}).get('differences', {})
        else:
            differences = collections.defaultdict(list)
            expected = a2l_groups((evidence / f'dwarf-{ident}-addr2line.txt').read_text(encoding='utf-8'))
            answers = {int(q[1], 16): q for q in recs((evidence / f'dwarf-{ident}-queries.tsv').read_text(encoding='utf-8'), 'Q')}
            import subprocess
            names = sorted({q[3] for q in answers.values()})
            result = subprocess.run([r'C:\Qt\Tools\mingw1310_64\bin\c++filt.exe'], input='\n'.join(names) + '\n',
                                    capture_output=True, encoding='utf-8', errors='replace', creationflags=subprocess.CREATE_NO_WINDOW)
            name_map = dict(zip(names, result.stdout.splitlines()))
            for pc, answer in answers.items():
                frames = expected.get(pc + base)
                if not frames:
                    continue
                if frames[0][2] and (int(answer[5]) != 0 or int(answer[7]) != frames[0][2] or basename(answer[6]) != basename(frames[0][1])):
                    differences['line'].append({'pc': hex(pc), 'ours': answer[5:9], 'oracle': frames})
                name = name_map.get(answer[3], answer[3])
                if frames[-1][0] != '??' and name != frames[-1][0] and name.removeprefix('_') != frames[-1][0]:
                    differences['name'].append({'pc': hex(pc), 'ours': answer[2:5], 'oracle': frames})
            inline_path = evidence / f'dwarf-{ident}-inline.tsv'
            if inline_path.exists():
                groups = collections.defaultdict(list)
                for frame in recs(inline_path.read_text(encoding='utf-8'), 'I'):
                    groups[int(frame[1], 16)].append(frame)
                for pc, got in groups.items():
                    wanted = expected[pc + base]
                    good = len(got) == len(wanted) and all(int(g[4]) == w[2] and
                        (basename(g[3]) == basename(w[1]) or (not w[2] and w[1] in ('', '??'))) for g, w in zip(got, wanted))
                    if not good:
                        differences['inline'].append({'pc': hex(pc), 'ours': got, 'oracle': wanted})
        pcs = sorted({int(item['pc'], 16) for kind in ('line', 'inline', 'name') for item in differences.get(kind, [])})
        if pcs:
            answers, errors = symbolize(row['path'], [pc + base for pc in pcs])
            llvm = dict(zip(pcs, answers))
            (OUT / 'secondary' / f'{phase}-dwarf-{ident}.json').write_text(
                json.dumps({'tool': 'F:/dev/llvm/22.1.8/bin/llvm-symbolizer.exe', 'stderr': errors, 'answers': answers}, indent=2), encoding='utf-8')
        else:
            llvm = {}
        for kind, items in differences.items():
            for item in items:
                pc = int(item['pc'], 16)
                frames = llvm[pc]['Symbol']
                is_object = row['path'].endswith('.o')
                if kind == 'name':
                    if item['ours'][0] == '3' and ident in ('0109', '0111'):
                        category = 'missing_split_companion'
                    elif ident in ('0148', '0149', '0150', '0128'):
                        category = 'debug_function_vs_symtab_name'
                    elif item['oracle'][-1][0] == 'operator()' and item['ours'][1].startswith('_ZZ'):
                        category = 'raw_vs_short_lambda_name'
                    elif is_object:
                        category = 'gnu_relocations_or_section_ambiguity'
                    elif item['oracle'][-1][0] != frames[-1]['FunctionName']:
                        category = 'gnu_dwarf5_indexed_ranges'
                    else:
                        category = 'unclassified'
                elif kind == 'line':
                    ours = item['ours']
                    agrees = int(ours[0]) == 0 and int(ours[2]) == frames[0]['Line'] and basename(ours[1]) == basename(frames[0]['FileName'])
                    if agrees:
                        category = 'gnu_relocations_or_filename'
                    elif is_object:
                        category = 'overlapping_object_sections'
                    else:
                        category = 'unclassified'
                else:
                    ours = item['ours']
                    agrees = len(ours) == len(frames) and all(int(a[4]) == b['Line'] and
                        (basename(a[3]) == basename(b['FileName']) or not b['Line']) for a, b in zip(ours, frames))
                    unknown_leaf = len(ours) == len(frames) and frames[0]['Line'] == 0 and int(ours[0][4]) != 0 and all(
                        int(a[4]) == b['Line'] and (basename(a[3]) == basename(b['FileName']) or not b['Line'])
                        for a, b in zip(ours[1:], frames[1:]))
                    if unknown_leaf:
                        decoded = (evidence / f'dwarf-{ident}-decodedline.txt').read_text(encoding='utf-8')
                        independent_rows = set()
                        for text_line in decoded.splitlines():
                            parsed = re.match(r'^\s*(.+?)\s+(\d+)\s+(0x[0-9a-fA-F]+|0)\b', text_line)
                            if parsed:
                                independent_rows.add((int(parsed[3], 16), int(parsed[2]), basename(parsed[1])))
                        unknown_leaf = (pc + base, int(ours[0][4]), basename(ours[0][3])) in independent_rows
                    item['llvm_unknown_leaf_confirmed_by_gnu_line_row'] = unknown_leaf
                    agrees = agrees or unknown_leaf
                    if agrees:
                        category = 'gnu_dwarf5_indexed_ranges'
                    elif is_object:
                        category = 'overlapping_object_sections'
                    else:
                        category = 'unclassified'
                if category == 'unclassified':
                    audit.unclassified.append((kind, ident, item))
                if category in ('overlapping_object_sections', 'gnu_relocations_or_section_ambiguity'):
                    candidates = [symbol for symbol in native_functions if int(symbol[1], 16) <= pc < int(symbol[1], 16) + int(symbol[2])]
                    variants = {(basename(line[6]), int(line[3])) for line in native_lines
                                if int(line[1], 16) <= pc < int(line[2], 16)}
                    independent_rejection = kind == 'name' and item['oracle'][-1][0] != frames[-1]['FunctionName']
                    if len(candidates) < 2 and len(variants) < 2 and not independent_rejection:
                        audit.unclassified.append(('ambiguity_without_multiple_records', kind, ident, item))
                    item['raw_function_candidate_count'] = len(candidates)
                    item['raw_line_variant_count'] = len(variants)
                    item['raw_function_examples'] = candidates[:3]
                item['llvm'] = frames
                audit.add('dwarf_' + kind, category, ident, row['path'], item)
        if phase == 'after':
            # A decoder enumeration comparison, including zero-length rows.
            native = {(int(line[1], 16) + base, int(line[3]), basename(line[6])) for line in recs(dump, 'L')}
            decoded = (evidence / f'dwarf-{ident}-decodedline.txt').read_text(encoding='utf-8')
            for line in decoded.splitlines():
                match = re.match(r'^\s*(.+?)\s+(\d+|-)\s+(0x[0-9a-fA-F]+|0)\b', line)
                if not match or match[2] == '-':
                    continue
                record = (int(match[3], 16), int(match[2]), basename(match[1]))
                if record in native:
                    continue
                category = 'gnu_dwarf5_filename' if ident in ('0044', '0046', '0076', '0078', '0100', '0102', '0122', '0123') else 'gnu_unsupported_relocations'
                alternatives = sorted(value for value in native if value[0] == record[0])[:5]
                audit.add('decodedline', category, ident, row['path'], {'pc': hex(record[0] - base), 'oracle': record, 'ours': alternatives})


def main():
    for phase in ('before', 'after'):
        audit = Audit()
        dwarf(phase, audit)
        audit.save(phase + '-classification.json')
        print(phase, {key: dict(value) for key, value in audit.categories.items()}, 'unclassified', len(audit.unclassified), flush=True)


if __name__ == '__main__':
    main()
