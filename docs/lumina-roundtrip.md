# Local Lumina round trip with IDA 9.4

This experiment checks whether a name and repeatable function comment survive a
push from one IDA database and a pull into a fresh database. It uses a tiny
C function compiled locally. It does not publish benchmark inputs or use a
public Lumina server.

## Start Dazhbog

Use a fresh working directory and leave the process running in the foreground.
Cloning and building need access to the repository and Rust dependencies.
The runtime config below binds both listeners to loopback and defines no
upstreams. Use this configuration only on a trusted local machine. Both
listeners use plaintext.

```sh
work=$(mktemp -d)
git clone https://github.com/19h/dazhbog.git "$work/dazhbog"
cd "$work/dazhbog"
git checkout --detach e56a1e657223993a159f5a71072067050025b0c5
cargo build --locked --bin dazhbog
mkdir "$work/local"
cd "$work/local"
cat > config.toml <<'CONFIG'
engine.data_dir = "data"
lumina.bind_addr = "127.0.0.1:31234"
lumina.use_tls = false
http.bind_addr = "127.0.0.1:31235"
debug.dump_hello = false
debug.dump_pull = false
CONFIG
../dazhbog/target/debug/dazhbog config.toml
```

The database stays under the private working directory. Start with empty
storage for each trial so an existing version cannot influence selection.
Stop the foreground process with Ctrl-C after checking the result.

## Run the client

In a second terminal, from the BinDiff-NG checkout on macOS with clang,
Python 3, sandbox-exec and a configured IDA Professional 9.4 installation,
run the [probe](../tools/scripts/lumina_roundtrip.py).

```sh
python3 tools/scripts/lumina_roundtrip.py
```

The script starts two batch-mode instances of the IDA GUI executable. Each
gets a separate temporary IDAUSR with a copy of the local ida.reg, a freshly
compiled program and a new database. It sets LUMINA_TLS=false and passes
[the session option](https://docs.hex-rays.com/9.0/user-guide/user-interface/menu-bar/view/lumina-options)
`-Olumina:host=127.0.0.1:port=31234`. The macOS sandbox limits outbound
connections from each IDA process to localhost port 31234. The script makes
no permanent changes to IDA settings.

The first instance renames the generated function and sets its repeatable
comment to the same random marker. It pushes that one function through
IDA's native Lumina client. The second instance computes the key independently
and pulls with automatic application enabled. The script checks the keys,
returned name, applied name and applied comment.

## Observed result

On our macOS run, the function was **48 bytes** long. Its Lumina key was
**16 bytes**, represented by 32 hexadecimal characters.

| Phase | Initial name | Operation codes | Final name and repeatable comment |
| --- | --- | --- | --- |
| Push | `_sum_squares` | `[1]` | `bd87_daee3a7e06ca` |
| Pull | `_sum_squares` | `[0]` | `bd87_daee3a7e06ca` |

Use the key printed by your run. The marker changes each time and the key can
vary with the architecture and compiler. This was our independent HTTP check.

```sh
curl --noproxy '*' -fsS http://127.0.0.1:31235/api/function/a88191c1249df6fdd20af9f10b1f38dc
```

The response contained that exact key in `key_hex`, the marker in `name`
and the same text in `MDK_FRPTCMT`. The decoder reported no errors. This
establishes interoperability for the fixture. It does not measure coverage
across different builds.
