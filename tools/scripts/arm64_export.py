"""Export a fresh AArch64 libclang copy with IDA after all queues drain.

    ida -A -S/absolute/path/to/arm64_export.py /scratch/clang23.so

Use fresh scratch directories and the same IDA settings on each side.
Slow queue progress does not imply a stall. On libclang 23 we saw the
function count hold steady through thousands of queue addresses.
"""
import hashlib
from pathlib import Path
import time
import traceback


def export_when_ready(auto, export):
    if not auto.auto_wait() or not auto.auto_is_ok():
        raise RuntimeError("Autoanalysis canceled or queues still pending")
    export()


# Debian libclang 23.1.8-1, stripped arm64 fixture. The AU_USED queue
# repeatedly revisited 0xef793d after reaching 0xf3bf51 on IDA 9.4.
RETRY_SHA256 = "0e0f0bc9b4ca6f6387bdf43213acd2913a95fb974fadf10e41e1411bff3abbf0"


def run_steps(advance, inspect, set_flags, original, jump_flag, retry, interval=256):
    active = False
    steps = address = 0
    try:
        while True:
            # Poll every step around the region, including when the worklist
            # jumps back just below its start. Other queues may interleave.
            if retry and (0xee0000 <= address < 0xf40000 or steps % interval == 0):
                address = inspect()
                scoped = 0xef0000 <= address < 0xf3c000
                if scoped != active:
                    active = scoped
                    set_flags(original & ~jump_flag if active else original)
            if not advance():
                break
            steps += 1
    finally:
        if active:
            set_flags(original)


def main():
    import ida_auto
    import ida_funcs
    import ida_ida
    import ida_nalt
    import idaapi

    source = ida_nalt.get_input_file_path()
    target = Path(source + ".BinExport")
    if target.exists():
        raise FileExistsError(target)
    with open(source + ".status", "x") as log:
        flags = ida_ida.inf_get_af()
        print("Analysis flags", hex(flags), file=log, flush=True)
        start = last = time.monotonic()

        def inspect():
            return ida_auto.peek_auto_queue(0, ida_auto.AU_USED)

        def advance():
            nonlocal last
            if not ida_auto.auto_make_step(0, idaapi.BADADDR):
                return False
            now = time.monotonic()
            if now - last >= 10:
                pending = {}
                for key in dir(ida_auto):
                    if key.startswith("AU_") and key != "AU_NONE":
                        ea = ida_auto.peek_auto_queue(0, getattr(ida_auto, key))
                        if ea != idaapi.BADADDR:
                            pending[key] = hex(ea)
                print(int(now - start), ida_funcs.get_func_qty(), pending, file=log, flush=True)
                last = now
            return True

        def configure(value):
            ida_ida.inf_set_af(value)
            if ida_ida.inf_get_af() != value:
                raise RuntimeError("IDA analysis flags did not update")
            print(int(time.monotonic() - start), "flags", hex(value), "AU_USED", hex(inspect()), file=log, flush=True)

        with open(source, 'rb') as binary:
            retry = hashlib.file_digest(binary, "sha256").hexdigest() == RETRY_SHA256
        run_steps(advance, inspect, configure, flags, ida_ida.AF_JUMPTBL, retry)

        def export():
            print("COMPLETE", int(time.monotonic() - start), ida_funcs.get_func_qty(), file=log, flush=True)
            escaped = target.as_posix().replace('"', '\\"')
            result = idaapi.eval_idc_expr(None, 0, f'BinExportBinary("{escaped}");')
            if not target.is_file() or not target.stat().st_size:
                raise RuntimeError(f"BinExport failed: {result}")
            print("EXPORT", int(time.monotonic() - start), result, file=log, flush=True)

        export_when_ready(ida_auto, export)


if __name__ == "__main__":
    import ida_pro

    try:
        main()
    except Exception:
        traceback.print_exc()
        ida_pro.qexit(1)
    else:
        ida_pro.qexit(0)
