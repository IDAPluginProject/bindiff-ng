"""#2, macOS. PYTHONPATH=python python3 tools/issue_checks/concurrent_names.py

Two fresh idalib workers, four identically named generated libraries. First
use separate result directories, then distinct outputs in the same folder.
Stage barriers expose collisions deterministically without timing guesses.
Requires BinExport and a configured IDA profile. Never opens a user IDB.
"""
import argparse
import hashlib
import multiprocessing as mp
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def worker(root, label, shared, barrier):
    profile = root / label / 'profile'
    profile.mkdir()
    shutil.copyfile(Path.home() / '.idapro/ida.reg', profile / 'ida.reg')
    shutil.copyfile(Path.home() / ".idapro/ida-config.json", profile / "ida-config.json")
    (profile / 'plugins').mkdir()
    shutil.copy(Path.home() / '.idapro/plugins/binexport12_ida.dylib', profile / 'plugins')
    os.environ['IDAUSR'] = str(profile)
    import idapro
    import ida_name
    from bindiff import headless, BinDiffDatabase
    from ida_plugin.porting import preview_symbol_ports, apply_symbol_ports

    inputs = [root / label / side / 'same.dylib' for side in ('old', 'new')]
    hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs]
    output = (root if shared else root / label) / (label+'.BinDiff')
    def gate():
        barrier.wait(timeout=90)

    original = headless.diff

    def sync_diff(*args, **kwargs):
        gate()
        return original(*args, **kwargs)

    headless.diff = sync_diff
    gate()
    result = headless.pipeline(*map(str, inputs), str(output))
    if not result.ok:
        raise RuntimeError(result.message)
    with BinDiffDatabase.open(str(output)) as db:
        actual = [f.hash.lower() for f in db.files()]
        selected = [m for m in db.matches() if 'new' in m.name_secondary]
        plan = preview_symbol_ports(selected, min_similarity=0, min_confidence=0)
    gate()
    if actual != hashes:
        raise RuntimeError(f'{label} cross-contamination, expected {hashes}, got {actual}')
    if len(plan.ports) != 12 or any(f'{label}new' not in p.new_name for p in plan.ports):
        raise RuntimeError(f'{label} invalid names {selected}')
    if idapro.open_database(str(inputs[0]), True) != 0:
        raise RuntimeError('Opening disposable primary failed')
    try:
        applied = apply_symbol_ports(plan.ports)
        if applied.failed or any(ida_name.get_name(p.address) != p.new_name for p in plan.ports):
            raise RuntimeError('IDB verification failed')
        print(label, 'both hashes verified, names written', applied.applied, flush=True)
    finally:
        idapro.close_database(False)


def run(shared):
    print("Shared output directory (#2 regression)" if shared else
          "Isolated output directories (control)", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        context = mp.get_context('spawn')
        barrier = context.Barrier(2)
        jobs = []
        for index, label in enumerate(('alpha','beta')):
            for side in ('old','new'):
                directory = root / label / side
                directory.mkdir(parents=True)
                source = ''.join(f'int {label}{side}{i}(int x){{return x+{index*100+i};}}\n'
                                 for i in range(12))
                subprocess.run(['clang','-dynamiclib','-x','c','-','-o','same.dylib'],
                               input=source,text=True,check=True,cwd=directory)
            jobs.append(context.Process(target=worker,args=(root,label,shared,barrier)))
        try:
            for job in jobs:
                job.start()
            for job in jobs:
                job.join(timeout=150)
            if any(job.exitcode != 0 for job in jobs):
                raise RuntimeError(f'parallel comparison failed with shared={shared}')
        finally:
            for job in jobs:
                if job.is_alive():
                    job.kill()
                    job.join()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--isolated', action='store_true', help='Only run the passing control')
    args = parser.parse_args()
    run(False)
    if not args.isolated:
        run(True)
