# Browser workbench integration

Keep the native engine authoritative. TypeScript selects options and versions, Python validates them and handles local storage and navigation. WebAssembly would duplicate the engine build while IDA still needs a local bridge.

%% taskgraph
A [IDA navigation] -> D
B [Workspace versions] -> D
C [Matching options] -> D
D [Integration and verification]

## Contracts
- A. Opt-in IDA function selection both ways with binary identity checks, no remote execution. Exercise in a disposable IDA session.
- B. Named workspaces persist labeled export IDs under the service cache. Compare any two versions after restart.
- C. Browser exposes native presets and ordered steps. Configuration follows the comparison through cache and graph lookup.
- D. Integrate browser and routes, build packaged assets, exercise Chrome and Python regressions.

## Review Focus
Wrong-side navigation, stale cache reuse, invalid input, lost updates and compatibility with the default comparison.

## Reproducing the checks

Build the web assets first. Use a Python environment with the native extension, protobuf and Playwright. Pass --executable with the Chrome executable if Playwright has no bundled browser.

```sh
(cd web && npm ci && npm run build)
export PYTHONPATH="$PWD/python"
python -m pytest python/tests/test_web*.py
python web/smoke.py
python web/workspaces_smoke.py
python web/ida_smoke.py --ida "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida"
```

The last command launches a licensed IDA GUI against a temporary copy of the Insider fixture. It verifies the browser selection, the actual IDA cursor and the return jump while a browser filter hides the destination.
