"""Probe local Dazhbog from two fresh IDA 9.4 profiles on macOS.

Start an isolated, forwarding-disabled Dazhbog on 127.0.0.1:31234 first.
Run python3 tools/scripts/lumina_roundtrip.py. Only generated toy code is used.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import traceback
import uuid


def probe():
    import ida_funcs
    import ida_kernwin
    import ida_lumina as lum
    import ida_name
    import ida_pro
    import idautils

    mode = os.environ["ROUNDTRIP_MODE"]
    marker = os.environ["ROUNDTRIP_MARKER"]
    ea, = (ea for ea in idautils.Functions() if 'sum_squares' in ida_funcs.get_func_name(ea))
    before = ida_name.get_name(ea)
    if mode == "push":
        if not ida_name.set_name(ea, marker) or not ida_funcs.set_func_cmt(
                ida_funcs.get_func(ea), marker, True):
            raise RuntimeError("could not annotate fixture")
    info = lum.func_info_t()
    size, key = lum.calc_function_metadata(info, ea)
    report = dict(mode=mode, version=ida_kernwin.get_kernel_version(),
                  before=before, key=key.hex(), size=size)
    client = lum.get_server_connection()
    if not client:
        raise RuntimeError("local Lumina connection unavailable")
    if mode == "push":
        opts = lum.push_md_opts_t()
        opts.eas.push_back(ea)
        result = lum.push_md_result_t()
        if not client.push_md(result, opts):
            raise RuntimeError("push failed")
    else:
        addresses = ida_pro.eavec_t()
        addresses.push_back(ea)
        result = client.pull_md(addresses, lum.PULL_MD_AUTO_APPLY)
        report["returned"] = [f.name for f in result.results]
    report["codes"] = list(result.codes)
    report["after"] = ida_name.get_name(ea)
    report["comment"] = ida_funcs.get_func_cmt(ida_funcs.get_func(ea), True)
    return report


def child():
    import ida_pro
    try:
        report = probe()
    except Exception:
        report = dict(error=traceback.format_exc())
    Path('probe.json').write_text(json.dumps(report))
    ida_pro.qexit(0)


def run(mode, marker):
    ida = "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida"
    policy = ('(version 1)(allow default)(deny network-outbound)'
              '(allow network-outbound (remote ip "localhost:31234"))')
    with tempfile.TemporaryDirectory() as folder:
        d = Path(folder)
        shutil.copy(Path.home()/'.idapro/ida.reg', d)
        subprocess.run(['clang','-x','c','-','-o','toy'], cwd=d, check=True,
                       input=b'int sum_squares(int a,int b){return a*a+b*b;} int main(int n,char**v){return sum_squares(n,3);}')
        env = dict(os.environ, IDAUSR=folder, LUMINA_TLS="false",
                   ROUNDTRIP_MODE=mode, ROUNDTRIP_MARKER=marker)
        with (d/'out').open('w') as log:
            p = subprocess.run(['sandbox-exec','-p',policy,ida,"-Olumina:host=127.0.0.1:port=31234",'-A','-c','-L'+folder+'/log',
                                '-S'+str(Path(__file__).resolve()),folder+'/toy'],
                               cwd=d, env=env, stdout=log, stderr=log, timeout=40)
        if p.returncode or not (d/'probe.json').exists():
            raise RuntimeError((d/'log').read_text()[-800:] if (d/'log').exists() else (d/'out').read_text()[-500:])
        report = json.loads((d/'probe.json').read_text())
        print(report, flush=True)
        if 'error' in report:
            print((d/'log').read_text()[-800:])
            raise RuntimeError(report['error'])
        return report


if __name__ == '__main__':
    if 'ROUNDTRIP_MODE' in os.environ:
        import ida_auto
        ida_auto.auto_wait()
        child()
    else:
        name = 'bd87_' + uuid.uuid4().hex[:12]
        source = run('push', name)
        dest = run('pull', name)
        if (source['key'] != dest['key'] or dest['before'] == name or
                dest['returned'] != [name] or dest['after'] != name or dest['comment'] != name):
            raise RuntimeError('metadata roundtrip failed')
