# pqc-instant-payments-lab

A local reference lab for a hybrid post-quantum and QKD security layer on instant-payment instructions (Pix / TIPS style). It is built on public standards only: NIST FIPS 203 (ML-KEM-768), NIST FIPS 204 (ML-DSA-65), X25519, Ed25519, AES-256-GCM, HKDF-SHA256, and the ETSI GS QKD 014 key-delivery API.

This is a learning project. The payment instructions, SAE identifiers, and balances are made up. Nothing here is connected to Pix SPI, TIPS, a bank, or a QKD vendor, and nothing here is a production payment or TLS stack.

The whole design in one sentence: **each payment is sealed under a fresh KEM, authenticated with the suite's signature, settled exactly once by idempotency key and end-to-end ID, and if the QKD key pool is empty or the KMS is slow or unreachable the payment goes out in pure PQC instead of being dropped.**

## What it does

1. Two lab participants (`SAE-DEBTOR`, `SAE-CREDITOR`) generate classical keys (X25519, Ed25519) and PQC keys (ML-KEM-768, ML-DSA-65) with Cloudflare CIRCL. No CGo, no liboqs.
2. The debtor seals an ISO-20022 / Pix-inspired instruction: end-to-end ID, idempotency key, integer minor-unit amount, currency, debtor/creditor keys, timestamp.
3. Hybrid mode combines X25519, ML-KEM-768, and optional QKD key bytes with HKDF-SHA256, then signs with both Ed25519 and ML-DSA-65.
4. A local ETSI GS QKD 014 simulator serves `/status`, `/enc_keys`, and `/dec_keys`, with a finite generation rate, a bounded pool, and SAE-side batching.
5. The creditor verifies signatures, fetches the QKD key, opens AES-256-GCM, checks the replay window, and settles. If the KMS cannot deliver the key any more, nothing settles, the creditor answers `qkd_key_unavailable`, and the debtor seals the same instruction in pure PQC. A repeated idempotency key with the same payload is a replay; the same key with a different payload is a conflict; a reused end-to-end ID is rejected.

## Architecture

```mermaid
flowchart LR
  Debtor["SAE-DEBTOR<br/>seal + sign"]
  KMS["ETSI GS QKD 014<br/>local KMS simulator"]
  Env["JSON envelope<br/>KEM + nonce + ciphertext + sigs"]
  Creditor["SAE-CREDITOR<br/>verify, open, settle"]

  Debtor -->|"enc_keys / status"| KMS
  Debtor --> Env --> Creditor
  Creditor -->|"dec_keys by key_ID"| KMS
```

```text
classical : X25519  + Ed25519            + AES-256-GCM
pure PQC  : ML-KEM-768 + ML-DSA-65       + AES-256-GCM
hybrid    : X25519 + ML-KEM-768 + QKD    + Ed25519 + ML-DSA-65 + AES-256-GCM
fallback  : pure PQC, when QKD cannot supply a key in time
```

The sender chooses the suite, so the recipient sets the floor: the settlement processor refuses classical envelopes unless `AllowClassical` is set, and only the baseline measurements set it. Otherwise one forged Ed25519 signature would be enough to spend.

Hybrid HKDF input is `X25519_ss || ML-KEM_ss || QKD_key`. The QKD `key_ID` travels in the envelope; the key bytes do not. AES-GCM AAD covers version, mode, identities, KEM material, and the QKD key ID. Signatures cover AAD, nonce, and ciphertext.

## Quickstart

Requirements: Go 1.22 or newer. The race detector needs a C toolchain.

```bash
git clone https://github.com/narditech/pqc-instant-payments-lab.git
cd pqc-instant-payments-lab
make test
make demo
make bench
```

`make demo` starts an in-process KMS, runs four short bursts, and prints a comparison table. `make bench` does the same with a larger sample and then runs the Go `Benchmark*` cases.

HTTP settlement node plus the KMS simulator:

```bash
go run ./cmd/lab serve -addr 127.0.0.1:8080
# GET  /healthz
# GET  /metrics
# POST /v1/payments   JSON envelope
```

The serve path is a lab endpoint. It has no authentication.

## Measured results

Recorded at commit `934a5e5` on this lab environment: linux/amd64, Go 1.22.2, Intel Xeon, `go run ./cmd/bench -n 250 -warmup 15`. Latency is seal + open + settle, including local KMS HTTP for hybrid. Wire size is the JSON envelope.

| Scenario | ok | fail | p50 | p95 | p99 | tx/s | wire bytes | qkd_hybrid_used | pqc_fallback_exhausted | pqc_fallback_error |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| classical | 250 | 0 | 212.758µs | 225.346µs | 252.185µs | 4613.3 | 605 | 0 | 0 | 0 |
| pure-pqc | 250 | 0 | 307.688µs | 778.055µs | 1.159633ms | 2591.0 | 6311 | 0 | 0 | 0 |
| hybrid-qkd-healthy | 250 | 0 | 692.226µs | 1.225034ms | 1.631635ms | 1279.2 | 6535–6539 | 265 | 0 | 0 |
| hybrid-qkd-exhausted | 250 | 0 | 584.558µs | 1.184793ms | 1.624124ms | 1500.2 | 6319–6539 | 24 | 226 | 0 |

Healthy hybrid used 265 QKD keys because warmup is 15 payments plus 250 measured. Exhausted hybrid started with 24 keys and a zero generation rate: 24 hybrid seals, then 226 pure-PQC fallbacks, zero dropped payments.

Go microbenchmarks from the same run (`go test -bench=. -benchmem -count=1`):

| Benchmark | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| BenchmarkSealOpenClassical-4 | 218307 | 6576 | 79 |
| BenchmarkSealOpenPQC-4 | 390473 | 23864 | 85 |
| BenchmarkSealOpenHybrid-4 | 579178 | 26648 | 100 |
| BenchmarkProcessClassical-4 | 224403 | 9581 | 102 |
| BenchmarkProcessPQC-4 | 394590 | 26808 | 108 |
| BenchmarkProcessHybrid-4 | 844737 | 41513 | 273 |

These numbers describe this process on this machine. They are not a capacity claim for a payment scheme.

## Failure modes the tests cover

- Valid round-trip in classical, pure PQC, and hybrid.
- A classical-only envelope is refused by default, even with a valid Ed25519 signature.
- Tampered ciphertext and tampered signatures are rejected; nothing is settled.
- Idempotent retry returns the original settlement and does not move the balance twice.
- Same idempotency key with a different amount is `idempotency_key_conflict`.
- Reused end-to-end ID with a new idempotency key is rejected.
- New payments with timestamps outside the five-minute window are rejected.
- QKD pool exhaustion increments `pqc_fallback_exhausted` and still settles every payment.
- KMS timeout and unreachable KMS increment `pqc_fallback_error` and still settle.
- A KMS lost after sealing, while the debtor still has cached keys, increments `pqc_resealed` and still settles.
- `dec_keys` delivers each key once, as ETSI GS QKD 014 specifies, so a retried hybrid envelope is recognized by its digest and a forged one never reaches the KMS.
- A retry after the five-minute window returns the original settlement; a payment first seen after it is rejected.
- During a KMS outage only one caller per second waits for the timeout.
- Concurrent bursts and concurrent identical retries run under `-race`. Eight retries of one envelope produce exactly one commit.

```bash
go test -race ./...
go vet ./...
```

## Layout

```text
cmd/lab                 demo bursts and HTTP settlement server
cmd/bench               four-scenario comparison table
internal/crypto         classical, PQC, hybrid seal/open
internal/qkd            ETSI GS QKD 014 client, simulator, cache, telemetry
internal/payments       instruction, idempotency, settlement, HTTP
internal/harness        local wiring used by demo and bench
```

Exported entry points:

- `crypto.GenerateIdentity`, `crypto.Seal`, `crypto.Open`, `crypto.Envelope`
- `qkd.NewClient`, `qkd.Client.Status` / `EncKeys` / `DecKeys`, `qkd.NewSimulator`, `qkd.Source.Take` / `Fetch`, `qkd.Telemetry`
- `payments.Instruction`, `payments.Seal`, `payments.Processor.Process`, `payments.Server`

## Honest Limits

- The KMS is a software simulator of ETSI GS QKD 014. It generates keys with `crypto/rand`. There is no optical fiber, no CV-QKD or DV-QKD hardware, and no trusted-node QKD network.
- Key generation rate, pool size, and KMS delay are configuration knobs, not measurements of a QKD link.
- SAE identity on the simulator is an `X-SAE-ID` header. A real KME authenticates the SAE, typically with mutual TLS, as ETSI GS QKD 014 requires HTTPS.
- There is no Pix SPI, DICT, TIPS, ISO 20022 XML schema validation, or bank ledger. Instructions are a compact JSON subset used to exercise sealing, replay, and settlement.
- Fallback leaves the hybrid suite altogether: a pure-PQC envelope also drops X25519 and Ed25519.
- Each participant has one balance, whatever the currency of the instruction. Settled envelopes and idempotency keys stay in memory and are never pruned.
- Amounts are `int64` minor units. The lab does not implement scheme limits, fraud checks, or pending/settled state machines.
- This envelope is not a replacement for an audited TLS 1.3 stack, and it is not a certified cryptographic module.
- CIRCL implements FIPS 203 and FIPS 204 in pure Go. That is useful for a portable lab; it is not a FIPS 140 validation.
- Fallback to pure PQC keeps payments moving when QKD keys are unavailable. It also means a burst can silently leave the QKD path; the telemetry counters are there so that shift is visible.
- Hybrid wire size is dominated by ML-KEM-768 ciphertext and the two signatures, base64-encoded in JSON. A production encoding would be binary.
- Benchmarks include localhost HTTP to the simulator. They exclude WAN latency, HSM signing, and durable storage.

## License

MIT. See [LICENSE](LICENSE).
