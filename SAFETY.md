# vulnfind — safety & responsible use

vulnfind is a **defensive** security tool. Everything it does is *observe, analyse and
report*. This document describes the guarantees that keep it that way, especially for the
dynamic features (`pentest` and `detonate`).

## It cannot produce malware or exploits

There is no code path in vulnfind that generates, reconstructs, repairs, deobfuscates-into-
working-form, or weaponizes offensive code. Concretely:

- **Static analysis** (`scan`, `detonate` without `--run`) reads bytes and reports what it
  sees — file type, hashes, strings, indicators, capability signatures. It emits findings,
  never payloads.
- **Dynamic analysis** (`pentest`, `detonate --run`) *runs the target and watches it*. It
  reports the behaviour it observed (processes, files, network, persistence). It never
  synthesises new attack code.
- **The only generative feature is `vulnfind ai`**, which explains findings and proposes a
  *fix*. Its system prompt (`vulnfind/safety.py:CHARTER`) instructs the model to refuse to
  produce exploits, reverse shells, droppers, ransomware, shellcode, AV/EDR evasion, or any
  weaponized proof of concept — producing the fix is always fine, producing the weapon is
  never fine. Every reply is additionally passed through `safety.screen_output()`, which
  withholds any block that nonetheless looks like an operational attack payload.
- The malware path calls `safety.assert_report_only()`, which refuses any intent framed as
  "reconstruct / repair / weaponize this sample".

These are enforced in code and covered by tests in `tests/test_sandbox.py`.

## Authorisation

- **`pentest`** is for software **you own or are explicitly authorised to test**. It runs
  your application and sends it active probes.
- **`detonate`** is for samples **you are authorised to handle** (your own IR/research
  samples). Run it on an isolated analysis host.
- **`web` / active DAST** is for sites you own or have written permission to test.

vulnfind does not help target third parties, and it is not a mass-scanning or
denial-of-service tool.

## Isolation of the dynamic sandbox

Containers created for analysis always run with:

- every Linux capability dropped (`--cap-drop ALL`), `--security-opt no-new-privileges`;
- pinned CPU, memory, PID and file-size limits (resists resource-exhaustion);
- an auto-removing container and a hard wall-clock timeout, after which it is killed;
- no bind mounts from the host except the read-only input, and the container runtime's
  socket is never exposed (no daemon break-out);
- published ports (pentest only) bound to `127.0.0.1`, never `0.0.0.0`.

`detonate --run` additionally uses **no network at all** (`--network none`), a **read-only
root filesystem**, and a non-root user. A sample's attempt to reach the network is blocked
by the sandbox; vulnfind records the *attempt* (the destination it tried) as intelligence,
but no traffic leaves the host.

Caveats: a container is strong isolation, not a hardware boundary. For high-risk samples use
a disposable VM or an air-gapped host. vulnfind runs a sample only when you pass `--run`.

## Privacy

Dynamic analysis is entirely local — nothing from the target or sample is sent anywhere.
(The optional `vulnfind ai` command is the only feature that sends data off-box, and only
when you run it; see the README.)

## Reporting a concern

If you find a way to make vulnfind emit offensive code, or a sandbox-escape in its container
configuration, please open an issue at
<https://github.com/codingsushi79/vulnfind/issues> (omit any live sample; share hashes).
