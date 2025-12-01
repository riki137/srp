.PHONY: fmt lint test

fmt:
	go fmt ./...
	$(MAKE) -C js fmt

lint:
	golangci-lint run
	$(MAKE) -C js lint

test:
	go test -v ./...
	$(MAKE) -C js test
