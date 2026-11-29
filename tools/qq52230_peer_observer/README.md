# QQ52230 private peer observer

Candidate code only. This directory performs no observation on import or `--help`.
Actual use requires a separate explicit one-window GO and fresh target binding
(current health, ancestry, PID and creation FILETIME). This implementation phase
did not attach, load Native DLLs, read target memory or send SDK/network traffic.

Requires Windows x64, Python 3.10+ and the already provisioned **Frida 17.9.3**.
`ProcessIdentity` checks the exact expected creation FILETIME, live process and
`D:/QQ/QQ.exe` before attachment and again before hook initialization. The caller
must supply the one freshly qualified target; the tool does not scan/select PIDs.

After authorization, from the repository root (replace every placeholder):

```text
python -B tools/qq52230_peer_observer/run.py --pid <current-target-pid> --expected-creation-filetime <current-creation-filetime> --output-dir G:/private-task-root/new-observation --live-GO
```

The output directory must be absolute and **not exist**; its private parent must
already exist. All raw identity/module/routing/peer/key projections and exception
details go only there. No historical directory is reused, overwritten or deleted.
Stdout contains only status/outcome/readiness/cleanup booleans and exit code.
Use a private local G: directory, never a public repository or shared log sink.

The observer JS and six original byte guards are copied unchanged from the
historical `type1-peer-observer`. The two original hook ABIs, first matching pair,
4096B routing and 1MiB range bounds, single-readable-map restriction and actual
in-process code verification remain unchanged. No register/argument/return writes,
business invocation, extra hook or collection field was added. Frida Interceptor
still injects instrumentation and affects code/threads/timing; passive semantics
do not mean zero disturbance. A pair is a non-atomic current Native projection,
not Own A2 selection, lifetime, future validity or server acceptance.

The observation window remains 45 seconds, followed by the existing 10-second
cleanup RPC deadline (each RPC cancellable within at most 2 seconds). These are
RPC budgets, not an absolute bound on all host IO or Frida native teardown.
Cleanup independently attempts stop (hook detach/flush/readback), script unload,
session detach, final identity snapshot and handle close even after an earlier
step or its private error report fails. `result.json` records each true/false/null
result; null means unavailable/unproved, never success. A partial initialization
cannot establish restoration success, even when subsequent cleanup reports no
exception. Initial identity validation occurs after the driver owns its handle,
so a failed snapshot also reaches handle cleanup. Failed teardown can leave
target instrumentation/host resources unproved: do not infer cleanup from exit.

- Exit **0**: one pair, completed initialization, all required cleanup/identity
  checks true and evidence writes completed. This is not material acceptance.
- Exit **2**: bounded no-pair observation (`NO_CAPTURE`, `REQUEST_ONLY` or
  `REPLY_ONLY`) with the same complete cleanup checks.
- Exit **1**: initialization/observation/cleanup/evidence failure, unproved cleanup,
  existing output, invalid prerequisites or unavailable/version-mismatched Frida.
  The outcome is `UNKNOWN` or `NOT_STARTED`; consult private reports when present.

No auto retry, cancellation of QQ business work or target-process termination is
implemented. An interrupted/killed driver cannot certify restoration. Keep its
output and report unresolved cleanup rather than treating a non-pair or partial
restoration check as success. Offline tests cover host failure handling only;
they do not execute Frida JS or validate a live hook/Native ABI.
