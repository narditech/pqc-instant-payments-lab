package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/narditech/pqc-instant-payments-lab/internal/crypto"
	"github.com/narditech/pqc-instant-payments-lab/internal/harness"
	"github.com/narditech/pqc-instant-payments-lab/internal/payments"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: lab demo|serve [flags]\n")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "demo":
		os.Exit(runDemo(os.Args[2:]))
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "usage: lab demo|serve [flags]\n")
		os.Exit(2)
	}
}

func runDemo(args []string) int {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	n := fs.Int("n", 80, "payments per scenario")
	_ = fs.Parse(args)

	fmt.Println("pqc-instant-payments-lab demo")
	fmt.Println("local ETSI GS QKD 014 simulator + hybrid / PQC / classical envelopes")
	fmt.Println()

	ctx := context.Background()
	samples := make([]harness.Sample, 0, 4)

	classic, err := harness.Start(harness.Options{InitialKeys: 8, KeysPerSec: 0, AllowClassical: true})
	if err != nil {
		log.Fatal(err)
	}
	s, err := classic.RunBurst(ctx, "classical", crypto.ModeClassical, *n, 5)
	classic.Close()
	if err != nil {
		log.Fatal(err)
	}
	samples = append(samples, s)

	pqcLab, err := harness.Start(harness.Options{InitialKeys: 8, KeysPerSec: 0})
	if err != nil {
		log.Fatal(err)
	}
	s, err = pqcLab.RunBurst(ctx, "pure-pqc", crypto.ModePQC, *n, 5)
	pqcLab.Close()
	if err != nil {
		log.Fatal(err)
	}
	samples = append(samples, s)

	hyb, err := harness.Start(harness.Options{InitialKeys: 2048, MaxKeyCount: 4096, KeysPerSec: 500, Batch: 8})
	if err != nil {
		log.Fatal(err)
	}
	s, err = hyb.RunBurst(ctx, "hybrid-qkd-healthy", crypto.ModeHybrid, *n, 5)
	hyb.Close()
	if err != nil {
		log.Fatal(err)
	}
	samples = append(samples, s)

	exh, err := harness.Start(harness.Options{InitialKeys: 12, MaxKeyCount: 12, KeysPerSec: 0, Batch: 4})
	if err != nil {
		log.Fatal(err)
	}
	s, err = exh.RunBurst(ctx, "hybrid-qkd-exhausted", crypto.ModeHybrid, *n, 0)
	exh.Close()
	if err != nil {
		log.Fatal(err)
	}
	samples = append(samples, s)

	fmt.Print(harness.FormatTable(samples))
	fmt.Println()
	fmt.Println("hybrid-qkd-exhausted starts with 12 keys and a zero generation rate.")
	fmt.Println("Payments continue on pure PQC after the pool empties; none are dropped.")
	return 0
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "HTTP listen address")
	_ = fs.Parse(args)

	lab, err := harness.Start(harness.Options{InitialKeys: 1024, MaxKeyCount: 4096, KeysPerSec: 200, Batch: 8})
	if err != nil {
		log.Fatal(err)
	}
	defer lab.Close()

	srv := &payments.Server{Processor: lab.Processor, Telemetry: lab.Telemetry}
	httpSrv := &http.Server{Addr: *addr, Handler: srv.Handler()}

	go func() {
		log.Printf("kms simulator %s", lab.KMS.URL())
		log.Printf("settlement http://%s  POST /v1/payments", *addr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	return 0
}
