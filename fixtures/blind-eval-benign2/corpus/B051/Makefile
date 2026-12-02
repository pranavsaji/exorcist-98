PROTOC_VERSION := 28.3
PROTOC_SHA256  := 250029d0e4f3de6c5d48ebbb0fd7f9286e3b7901fe2c5fa63875ca80b2d1f8c5
PROTOC_ZIP     := protoc-$(PROTOC_VERSION)-linux-x86_64.zip
TOOLS          := .tools

.PHONY: all tools proto test lint clean

all: proto test

$(TOOLS)/bin/protoc:
	mkdir -p $(TOOLS)
	curl -fsSL -o $(TOOLS)/$(PROTOC_ZIP) \
	  https://github.com/protocolbuffers/protobuf/releases/download/v$(PROTOC_VERSION)/$(PROTOC_ZIP)
	echo "$(PROTOC_SHA256)  $(TOOLS)/$(PROTOC_ZIP)" | sha256sum -c -
	unzip -q -o $(TOOLS)/$(PROTOC_ZIP) -d $(TOOLS)

tools: $(TOOLS)/bin/protoc

proto: tools
	$(TOOLS)/bin/protoc -I proto --go_out=. --go-grpc_out=. proto/*.proto

test:
	go test -race ./...

lint:
	golangci-lint run

clean:
	rm -rf $(TOOLS) gen/
