package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"
	"time"

	"github.com/narditech/pqc-instant-payments-lab/internal/crypto"
	"github.com/narditech/pqc-instant-payments-lab/internal/harness"
)

func main() {
	n := flag.Int("n", 250, "measured payments per scenario")
	warmup := flag.Int("warmup", 15, "warmup payments per scenario")
	flag.Parse()

	fmt.Printf("pqc-instant-payments-lab bench  n=%d warmup=%d  %s/%s  %s\n",
		*n, *warmup, runtime.GOOS, runtime.GOARCH, runtime.Version())
	fmt.Println("latency is seal + open + settle on this machine, including local KMS HTTP for hybrid.")
	fmt.Println()

	ctx := context.Background()
	samples := make([]harness.Sample, 0, 4)

	run := func(name string, mode crypto.Mode, opts harness.Options, warm int) {
		lab, err := harness.Start(opts)
		if err != nil {
			log.Fatal(err)
		}
		s, err := lab.RunBurst(ctx, name, mode, *n, warm)
		lab.Close()
		if err != nil {
			log.Fatal(err)
		}
		samples = append(samples, s)
	}

	run("classical", crypto.ModeClassical, harness.Options{InitialKeys: 4, KeysPerSec: 0, AllowClassical: true}, *warmup)
	run("pure-pqc", crypto.ModePQC, harness.Options{InitialKeys: 4, KeysPerSec: 0}, *warmup)
	run("hybrid-qkd-healthy", crypto.ModeHybrid, harness.Options{
		InitialKeys: 4096, MaxKeyCount: 8192, KeysPerSec: 1000, Batch: 16,
	}, *warmup)
	run("hybrid-qkd-exhausted", crypto.ModeHybrid, harness.Options{
		InitialKeys: 24, MaxKeyCount: 24, KeysPerSec: 0, Batch: 8,
	}, 0)

	fmt.Print(harness.FormatTable(samples))
	fmt.Println()
	for _, s := range samples {
		fmt.Printf("%s  elapsed=%s  p50=%s  p95=%s  p99=%s  wire=%d..%d B  hybrid=%d exhausted=%d error=%d\n",
			s.Name, s.Elapsed.Round(time.Millisecond),
			s.P50, s.P95, s.P99, s.WireMin, s.WireMax,
			s.Telemetry.QKDHybridUsed, s.Telemetry.PQCFallbackExhausted, s.Telemetry.PQCFallbackError)
	}

	exh := samples[len(samples)-1]
	if exh.Failed != 0 || exh.OK != exh.Count {
		fmt.Fprintf(os.Stderr, "exhausted scenario dropped payments: ok=%d fail=%d\n", exh.OK, exh.Failed)
		os.Exit(1)
	}
}
