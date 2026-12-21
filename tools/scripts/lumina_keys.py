"""Extract native function keys locally. Run once per input with IDA 9.4 idalib.

python3 tools/scripts/lumina_keys.py INPUT OUTPUT.json
Output maps function start addresses to keys or null, without names or bytes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def extract(source, destination):
    if destination.suffix != ".json":
        raise ValueError("Expected a .json output path")
    if source.resolve() in (destination.resolve(), destination.with_suffix(".metadata.json").resolve()):
        raise ValueError("Input and output paths must differ")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        profile = root / "profile"
        profile.mkdir()
        for filename in ("ida.reg", "ida-config.json"):
            shutil.copyfile(Path.home() / ".idapro" / filename, profile / filename)
        os.environ["IDAUSR"] = str(profile)
        import idapro
        import ida_funcs
        import ida_kernwin
        import ida_lumina
        import ida_nalt

        local = root / source.name
        shutil.copyfile(source, local)
        is_db = local.suffix.lower() in (".idb", ".i64")
        if local.suffix.lower() == ".idb":
            # idalib would search for upg32 next to the Python executable.
            # Let IDA itself upgrade only this disposable database copy.
            quit_script = root / "finish.py"
            quit_script.write_text("import ida_pro; ida_pro.qexit(0)\n")
            idat = Path(idapro.root_dir) / "idat"
            if not idat.is_file():
                idat = Path(idapro.root_dir) / "Contents/MacOS/idat"
            subprocess.run([str(idat), "-A",
                            "-S" + str(quit_script), str(local)], check=True, timeout=120)
            local = local.with_suffix(".i64")
            if not local.is_file():
                raise RuntimeError("Legacy database upgrade failed")
        if idapro.open_database(str(local), not is_db):
            raise RuntimeError(f"IDA could not open {source}")
        try:
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            if not is_db and ida_nalt.retrieve_input_file_sha256().hex() != digest:
                raise ValueError(f"IDA input hash mismatch for {source}")
            keys = {}
            for index in range(ida_funcs.get_func_qty()):
                address = ida_funcs.get_func_ea_by_num(index)
                result = ida_lumina.calc_function_metadata(ida_lumina.func_info_t(), address)
                key = result[1] if result else None
                keys[hex(address)] = key.hex() if key and len(key) == 16 and any(key) else None
            report = dict(
                ida=ida_kernwin.get_kernel_version(),
                sha256=(ida_nalt.retrieve_input_file_sha256() or b"").hex(),
                source_sha256=digest,
                input_md5=(ida_nalt.retrieve_input_file_md5() or b"").hex(),
                base=hex(ida_nalt.get_imagebase()),
                functions=len(keys),
                unavailable=sum(k is None for k in keys.values()),
            )
            destination.with_suffix(".metadata.json").write_text(json.dumps(report))
            destination.write_text(json.dumps(keys))
            print(destination, report, flush=True)
        finally:
            idapro.close_database(False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    extract(args.source, args.destination)
