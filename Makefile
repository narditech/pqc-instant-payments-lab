.PHONY: test bench demo vet

test:
	go test -race ./...

vet:
	go vet ./...

bench:
	go run ./cmd/bench -n 250 -warmup 15
	go test -bench=. -benchmem -count=1 ./internal/crypto ./internal/payments

demo:
	go run ./cmd/lab demo -n 80
