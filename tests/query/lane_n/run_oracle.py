"""Copyright (c) 2026 hors<horsicq@gmail.com>; SPDX-License-Identifier: MIT.
Run the lane-N SRM oracle comparison from the source tree (ctest xxsymbols_lane_n_oracle).

    python -I run_oracle.py --exe xxsymbols_query_lane_n.exe --source <xxsymbols source dir> --work <dir>
                            [--samples-dir <CPDBRipper samples>] [--require-all]

Inputs: oracle/oracle-inputs.txt, one path per line, relative to the xxsymbols source dir; a line starting with
"@samples/" names a corpus file under --samples-dir (not in the tree). Expected records: oracle/<name>.oracle.tsv
(produced by oracle.ps1 with System.Reflection.Metadata). The oracles are copied into --work and compared there by
compare_oracles.py, so the source tree is never written. A corpus input that is absent is skipped with a note,
unless --require-all is given (then it is a failure).
"""
import argparse
import os
import pathlib
import shutil
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=pathlib.Path, required=True)
    parser.add_argument('--source', type=pathlib.Path, required=True)
    parser.add_argument('--work', type=pathlib.Path, required=True)
    parser.add_argument('--samples-dir', type=pathlib.Path)
    parser.add_argument('--require-all', action='store_true')
    args = parser.parse_args()
    here = args.source / 'tests' / 'query' / 'lane_n' / 'oracle'
    shutil.rmtree(args.work, ignore_errors=True)
    args.work.mkdir(parents=True)
    resolved = []
    skipped = []
    for line in (here / 'oracle-inputs.txt').read_text(encoding='utf-8-sig').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('@samples/'):
            path = (args.samples_dir / line[len('@samples/'):]) if args.samples_dir else None
        else:
            path = args.source / line
        if path is None or not path.is_file():
            skipped.append(line)
            continue
        oracle = here / (path.name + '.oracle.tsv')
        if not oracle.is_file():
            print('ORACLE_MISSING:', oracle)
            return 1
        shutil.copyfile(oracle, args.work / oracle.name)
        resolved.append(str(path.resolve()))
    for line in skipped:
        print('ORACLE_SKIPPED_INPUT:', line, '(not found)')
    if skipped and args.require_all:
        print('ORACLE_INPUTS_INCOMPLETE: %d of %d inputs missing' % (len(skipped), len(skipped) + len(resolved)))
        return 1
    if not resolved:
        print('ORACLE_NO_INPUTS')
        return 1
    (args.work / 'oracle-inputs.txt').write_text('\n'.join(resolved) + '\n', encoding='utf-8')
    env = dict(os.environ)
    env.pop('XXSYM_LANE_N_ORACLE_OUT', None)
    compare = pathlib.Path(__file__).resolve().parent / 'compare_oracles.py'
    result = subprocess.run([sys.executable, '-I', '-B', str(compare), str(args.exe), str(args.work)], env=env)
    print('LANE_N_ORACLE_INPUTS: compared=%d skipped=%d exit=%d' % (len(resolved), len(skipped), result.returncode))
    return result.returncode


if __name__ == '__main__':
    sys.exit(main())
