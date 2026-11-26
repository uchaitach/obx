BINARY_OBX := bin/obx
BINARY_OBXD := bin/obxd
LINUX_DIR := bin/linux-amd64

.PHONY: build build-linux test clean

build:
	@mkdir -p bin
	go build -o $(BINARY_OBX) ./cmd/obx
	go build -o $(BINARY_OBXD) ./cmd/obxd

build-linux:
	@mkdir -p $(LINUX_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(LINUX_DIR)/obx ./cmd/obx
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(LINUX_DIR)/obxd ./cmd/obxd

test:
	go test -v ./...

clean:
	rm -rf bin/
