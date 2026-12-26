APP_NAME := ddos-tool
BIN_DIR := bin

.PHONY: all build build-all test vet docs clean

all: vet test build

test:
	@if ls *_test.go >/dev/null 2>&1; then \
		go test -race -v ./...; \
	else \
		echo "No *_test.go files present; running go vet ./... && go build ./..."; \
		go vet ./... && go build ./...; \
	fi

vet:
	go vet ./...

build:
	@mkdir -p $(BIN_DIR)
	go build -o $(BIN_DIR)/$(APP_NAME) .

build-all:
	@mkdir -p $(BIN_DIR)
	GOOS=darwin  GOARCH=arm64 go build -o $(BIN_DIR)/$(APP_NAME)-darwin-arm64 .
	GOOS=darwin  GOARCH=amd64 go build -o $(BIN_DIR)/$(APP_NAME)-darwin-amd64 .
	GOOS=linux   GOARCH=amd64 go build -o $(BIN_DIR)/$(APP_NAME)-linux-amd64 .
	GOOS=linux   GOARCH=arm64 go build -o $(BIN_DIR)/$(APP_NAME)-linux-arm64 .
	GOOS=windows GOARCH=amd64 go build -o $(BIN_DIR)/$(APP_NAME)-windows-amd64.exe .

docs:
	@chmod +x scripts/generate_pdf.sh
	@./scripts/generate_pdf.sh documentation.pdf

clean:
	rm -rf $(BIN_DIR)
