# Security Indication Service Makefile

# 变量定义
BINARY_NAME=security-indicator
OUTPUT_DIR=/home/sder/go/src/securityIndicationService
GO=go
GOFLAGS=-v
LDFLAGS=-s -w

# 默认目标
.PHONY: all
all: build

# 编译
.PHONY: build
build:
	@echo "🔨 编译 Security Indication Service..."
	$(GO) build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(OUTPUT_DIR)/$(BINARY_NAME) ./cmd/server
	@echo "✅ 编译完成: $(OUTPUT_DIR)/$(BINARY_NAME)"

# 清理
.PHONY: clean
clean:
	@echo "🧹 清理编译文件..."
	@rm -f $(OUTPUT_DIR)/$(BINARY_NAME)
	@rm -f $(BINARY_NAME)
	@echo "✅ 清理完成"

# 运行
.PHONY: run
run: build
	@echo "🚀 启动服务..."
	$(OUTPUT_DIR)/$(BINARY_NAME) server

# 安装依赖
.PHONY: deps
deps:
	@echo "📦 检查 Go 模块..."
	$(GO) mod tidy
	$(GO) mod download
	@echo "✅ 依赖检查完成"

# 测试编译（不输出文件）
.PHONY: test-build
test-build:
	@echo "🧪 测试编译..."
	$(GO) build -o /dev/null ./cmd/server
	@echo "✅ 编译测试通过"

# 编译所有平台
.PHONY: build-all
build-all:
	@echo "🔨 编译多平台版本..."
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o dist/$(BINARY_NAME)-linux-amd64 ./cmd/server
	GOOS=linux GOARCH=arm64 $(GO) build -ldflags="$(LDFLAGS)" -o dist/$(BINARY_NAME)-linux-arm64 ./cmd/server
	GOOS=darwin GOARCH=amd64 $(GO) build -ldflags="$(LDFLAGS)" -o dist/$(BINARY_NAME)-darwin-amd64 ./cmd/server
	GOOS=darwin GOARCH=arm64 $(GO) build -ldflags="$(LDFLAGS)" -o dist/$(BINARY_NAME)-darwin-arm64 ./cmd/server
	@echo "✅ 多平台编译完成，输出目录: dist/"

# 打包部署文件
.PHONY: package
package: build
	@echo "📦 打包部署文件..."
	@mkdir -p deploy
	@cp $(OUTPUT_DIR)/$(BINARY_NAME) deploy/
	@cp -r web deploy/ 2>/dev/null || true
	@tar -czf security-indicator-deploy.tar.gz deploy/
	@echo "✅ 打包完成: security-indicator-deploy.tar.gz"

# 安装到系统
.PHONY: install
install: build
	@echo "📥 安装到系统..."
	sudo cp $(OUTPUT_DIR)/$(BINARY_NAME) /usr/local/bin/
	sudo chmod +x /usr/local/bin/$(BINARY_NAME)
	@echo "✅ 安装完成: /usr/local/bin/$(BINARY_NAME)"

# 卸载
.PHONY: uninstall
uninstall:
	@echo "🗑️  卸载..."
	sudo rm -f /usr/local/bin/$(BINARY_NAME)
	@echo "✅ 卸载完成"

# 格式化代码
.PHONY: fmt
fmt:
	@echo "🎨 格式化代码..."
	$(GO) fmt ./...
	@echo "✅ 格式化完成"

# 代码检查
.PHONY: lint
lint:
	@echo "🔍 代码检查..."
	@which golangci-lint > /dev/null || (echo "❌ golangci-lint 未安装，请运行: go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest" && exit 1)
	golangci-lint run ./...
	@echo "✅ 检查完成"

# 显示帮助
.PHONY: help
help:
	@echo "Security Indication Service - Makefile 命令"
	@echo ""
	@echo "使用方法: make [target]"
	@echo ""
	@echo "可用目标:"
	@echo "  build        - 编译项目 (默认)"
	@echo "  clean        - 清理编译文件"
	@echo "  run          - 编译并运行服务"
	@echo "  deps         - 安装/更新依赖"
	@echo "  test-build   - 测试编译（不输出文件）"
	@echo "  build-all    - 编译所有平台版本"
	@echo "  package      - 打包部署文件"
	@echo "  install      - 安装到系统 (/usr/local/bin)"
	@echo "  uninstall    - 从系统卸载"
	@echo "  fmt          - 格式化代码"
	@echo "  lint         - 代码检查"
	@echo "  help         - 显示此帮助信息"
	@echo ""
	@echo "示例:"
	@echo "  make              # 编译项目"
	@echo "  make run          # 编译并运行"
	@echo "  make clean build  # 清理后重新编译"
	@echo "  make install      # 安装到系统"
