#!/usr/bin/env bash
# Rebuild the independent x86-64 compiler corpus in a new directory.
set -euo pipefail
SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SCRIPTS/../.." && pwd)"
PY="$(command -v python3)"
IDA="${IDA:-/Applications/IDA Professional 9.4.app/Contents/MacOS/ida}"
LLVM="${LLVM:-/opt/homebrew/opt/llvm@22}"
export PYTHONPATH="$REPO/python"
export PATH="$LLVM/bin:$PATH"
mkdir "${1:?provide a new output directory}"
cd "$1"
ROOT="$PWD"
while read -r digest url; do
  file="${url##*/}"
  curl -fsSL "$url" -o "$file"
  printf '%s  %s\n' "$digest" "$file" | shasum -a 256 -c -
done < "$SCRIPTS/optimization_corpus.sha256"

mkdir -p sysroot src/{sqlite,zlib,libpng}
for deb in *.deb; do
  ar -p "$deb" data.tar.xz | tar xJf - -C sysroot
done
tar xf zlib*.bz2 -C src/zlib --strip-components 1
tar xf libpng*.gz -C src/libpng --strip-components 1
unzip -jo *.zip '*/sqlite3.c' -d src/sqlite
cp src/libpng/scripts/pnglibconf.h.prebuilt src/libpng/pnglibconf.h
for project in zlib libpng sqlite; do
 mkdir -p "$project"
 for level in 1 3; do
  out="$PWD/$project/O$level"
  (
   cd "src/$project"
   files=()
   for f in *.c; do case "$f" in example.c|pngtest.c) continue;; esac; files+=("$f"); done
   clang -std=gnu17 --target=x86_64-linux-gnu --sysroot="$PWD/../../sysroot" -I../zlib -DHAVE_UNISTD_H -DPNG_INTEL_SSE_OPT=0 -fPIC -O"$level" -gdwarf-4 -fdebug-compilation-dir=. -c "${files[@]}"
   DYLD_LIBRARY_PATH="$LLVM/lib" ld.lld --build-id=sha1 -shared *.o -o "$out.debug"
   llvm-objcopy --strip-all "$out.debug" "$out.so"
  )
 done
done
cat > export.py <<'PY'
import ida_auto, ida_nalt, ida_pro, idaapi
if not ida_auto.auto_wait() or not ida_auto.auto_is_ok():
    ida_pro.qexit(1)
path = ida_nalt.get_input_file_path()
idaapi.eval_idc_expr(None, 0, 'BinExportBinary("' + path + '.BinExport");')
ida_pro.qexit(0)
PY
for project in zlib libpng sqlite; do
(
 cd "$project"
 mkdir -p ida
 for level in 1 3; do
  cp "O$level.so" ida/
  input="$PWD/ida/O$level.so"
  "$IDA" -A "-L$input.log" "-S$ROOT/export.py" "$input"
  "$PY" "$REPO/tools/scripts/mask_export_names.py" "$input.BinExport" "O$level.BinExport"
 done
 BINDIFF_CALL_TRACE="$PWD/confidence.csv" "$REPO/build/upstream-native/bindiff" --nologo --config "$REPO/bindiff.json" --primary O1.BinExport --secondary O3.BinExport --output_dir "$PWD" --output_format=bin > bench.log 2>&1
 "$PY" "$REPO/tools/scripts/clang_dwarf.py" O1.so O3.so O1.debug O3.debug O1_vs_O3.BinDiff labels.csv --exports O1.BinExport O3.BinExport --truth reference.csv > reference.json
)
done
