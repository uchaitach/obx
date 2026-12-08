BINARY_OBX := bin/obx
BINARY_OBXD := bin/obxd
LINUX_DIR := bin/linux-amd64

BASE_VERSION := 0.10.0
GIT_TAG := $(shell git describe --tags --exact-match 2>/dev/null || true)
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo nogit)
GIT_COUNT := $(shell git rev-list --count HEAD 2>/dev/null || echo 0)
BUILD_TIME := $(shell date +"%Y-%m-%dT%H:%M:%S%z")

ifneq ($(GIT_TAG),)
PKG_VERSION := $(GIT_TAG)
APP_VERSION := $(patsubst v%,%,$(GIT_TAG))
else
PKG_VERSION := v$(BASE_VERSION)-r$(GIT_COUNT)-g$(GIT_COMMIT)
APP_VERSION := $(BASE_VERSION)
endif

LDFLAGS := -X obtool/internal/version.Version=$(APP_VERSION) \
           -X obtool/internal/version.GitCommit=$(GIT_COMMIT) \
           -X obtool/internal/version.BuildTime=$(BUILD_TIME)

TARBALL_NAME := obx-$(PKG_VERSION)-linux-amd64.tar.gz

.PHONY: build build-linux package-linux test clean lab-build lab-up lab-down lab-e2e

build:
	@mkdir -p bin
	go build -ldflags="$(LDFLAGS)" -o $(BINARY_OBX) ./cmd/obx
	go build -ldflags="$(LDFLAGS)" -o $(BINARY_OBXD) ./cmd/obxd

build-linux:
	@mkdir -p $(LINUX_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w $(LDFLAGS)" -o $(LINUX_DIR)/obx ./cmd/obx
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w $(LDFLAGS)" -o $(LINUX_DIR)/obxd ./cmd/obxd

package-linux: build-linux
	@rm -f $(LINUX_DIR)/obx.tar.gz $(LINUX_DIR)/obx-*-linux-amd64.tar.gz $(LINUX_DIR)/obx-*-linux-amd64.tar.gz.sha256
	@printf "version=%s\npackage=%s\ngit_commit=%s\ngit_commits=%s\nbuild_time=%s\nplatform=linux/amd64\n" \
		"$(APP_VERSION)" "$(PKG_VERSION)" "$(GIT_COMMIT)" "$(GIT_COUNT)" "$(BUILD_TIME)" > $(LINUX_DIR)/VERSION
	tar -czf $(LINUX_DIR)/$(TARBALL_NAME) -C $(LINUX_DIR) obx obxd VERSION
	@(cd $(LINUX_DIR) && (shasum -a 256 $(TARBALL_NAME) 2>/dev/null || sha256sum $(TARBALL_NAME)) > $(TARBALL_NAME).sha256)
	@echo "离线包构建完成: $(LINUX_DIR)/$(TARBALL_NAME)"

test:
	CGO_ENABLED=0 go test -v ./...

clean:
	rm -rf bin/ devlab/bin/

lab-build: build-linux
	@mkdir -p devlab/bin
	cp $(LINUX_DIR)/obx devlab/bin/obx
	cp $(LINUX_DIR)/obxd devlab/bin/obxd
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o devlab/bin/obsim ./devlab/cmd/obsim
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o devlab/bin/obclient ./devlab/cmd/obclient-sim
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o devlab/bin/obuds ./devlab/cmd/obuds
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o devlab/bin/obpty ./devlab/cmd/obpty
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o devlab/bin/obdumper ./devlab/cmd/obdumper-sim
	cp devlab/bin/obdumper devlab/bin/obloader

lab-up: lab-build
	docker compose -f devlab/docker-compose.yml up -d --build

lab-down:
	docker compose -f devlab/docker-compose.yml down -v --remove-orphans

lab-e2e: lab-build
	./devlab/e2e.sh

