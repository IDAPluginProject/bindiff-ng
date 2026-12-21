# Native IDA 9.4 Lumina checks

Run on macOS with a configured IDA Professional 9.4 installation, clang and
the checkout on the Python path.

```sh
PYTHONPATH=python python3 tools/scripts/lumina_protocol_probe.py
```

The probe creates a temporary IDA profile, a compiled arithmetic function,
a fresh SQLite store and a loopback listener on an ephemeral port. Only
this disposable listener permits deletion. IDA runs under sandbox-exec
with outbound networking restricted to that port. The server records reply
kinds only. The probe exits IDA and removes the scratch directory.

| Operation | Observed in IDA 9.4 |
|---|---|
| 18 popularity | Native get_pop returned probe_square with frequency 1 after one pull. |
| 24 deletion | Native del_history returned true. A subsequent native pull returned -2, missing. |
| 47 metadata history | Native LuminaViewMd and LuminaMetadataHistory actions returned true. The server sent reply 48 before the separate socket client connected. |
| 43 info | IDAPython socket smoke check found the expected local identity and server label. |
| 45 stats | IDAPython socket smoke check found the expected global row and counts. |

The observed reply sequence was 49, 17, 15, 19, 15, 48, **49, 44, 46, 48**,
25, 15. The bold group came from a separate Python socket inside IDA
and includes an independent check that history contains the pushed name.
The native history action requires an initialized GUI. The probe waits for
the event loop before dispatching it. It does not assert how IDA renders
the history.

No callable native client methods for info or stats were found in the
installed IDAPython client or checkout SDK lumina_client_t. The socket
checks use constructed packets. Native decoding of these two replies
remains unverified.
