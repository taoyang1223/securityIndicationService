package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"securityIndicationService/internal/server"
	"securityIndicationService/web"
)

var currentMode = "" // "upf", "gnb", or "" for web UI only

func getPidFile(mode string) string {
	suffix := ""
	if mode != "" {
		suffix = "-" + mode
	}
	testFile := fmt.Sprintf("/var/run/security-indicator%s.pid.test", suffix)
	if err := os.WriteFile(testFile, []byte("test"), 0644); err == nil {
		os.Remove(testFile)
		return fmt.Sprintf("/var/run/security-indicator%s.pid", suffix)
	}
	return fmt.Sprintf("./security-indicator%s.pid", suffix)
}

func main() {
	if len(os.Args) < 2 {
		runServer("", []string{})
		return
	}

	switch os.Args[1] {
	case "server":
		runServer("", os.Args[2:])
	case "upf":
		runServer("upf", os.Args[2:])
	case "gnb":
		runServer("gnb", os.Args[2:])
	case "amf":
		runServer("amf", os.Args[2:])
	case "smf":
		runServer("smf", os.Args[2:])
	case "stop":
		stopServer("")
	case "stop-upf":
		stopServer("upf")
	case "stop-gnb":
		stopServer("gnb")
	case "stop-amf":
		stopServer("amf")
	case "stop-smf":
		stopServer("smf")
	case "status":
		checkStatus()
	case "help", "-h", "--help":
		printUsage()
	default:
		if strings.HasPrefix(os.Args[1], "-") {
			runServer("", os.Args[1:])
		} else {
			fmt.Printf("未知命令: %s\n", os.Args[1])
			printUsage()
			os.Exit(1)
		}
	}
}

func printUsage() {
	fmt.Print(`
Security Indication 用户面安全指示服务

用法:
  security-indicator [命令] [选项]

命令:
  server      启动 Web UI 服务 (默认)
  upf         以 UPF 模式启动（通过 Web UI 配置）
  gnb         以 gNB 模式启动（通过 Web UI 配置）
  amf         以 AMF 模式启动（通过 Web UI 配置）
  smf         以 SMF 模式启动（通过 Web UI 配置）
  stop        停止服务
  status      查看服务状态
  help        显示帮助信息

示例:
  sudo ./security-indicator                # 启动 Web UI
  sudo ./security-indicator upf            # UPF 模式
  sudo ./security-indicator gnb            # gNB 模式
  sudo ./security-indicator amf            # AMF 模式
  sudo ./security-indicator smf            # SMF 模式
  sudo ./security-indicator --port 8888    # 指定端口
  ./security-indicator stop                # 停止服务
  ./security-indicator status              # 查看状态

=== 两台机器部署 ===

  机器 A (UPF):
    sudo ./security-indicator upf
    # 打开 Web UI，配置 IP 和 PSK，点击「启动 UPF」

  机器 B (gNB):
    sudo ./security-indicator gnb
    # 打开 Web UI，配置 IP 和 PSK，点击「启动 gNB」

选项:
  --port       监听端口 (默认: 8080)
  --static     静态文件目录 (默认: 使用内嵌文件)
`)
}

func runServer(mode string, args []string) {
	currentMode = mode

	fs := flag.NewFlagSet("server", flag.ExitOnError)
	port := fs.Int("port", 8080, "listen port")
	staticDir := fs.String("static", "", "directory to serve static files")
	fs.Parse(args)

	// 在 UPF 或 gNB 模式下，检查并安装 strongSwan
	if mode == "upf" || mode == "gnb" {
		checkAndInstallStrongSwan()
	}

	if pid := readPID(mode); pid > 0 {
		if processExists(pid) {
			modeName := "Web UI"
			if mode != "" {
				modeName = strings.ToUpper(mode)
			}
			fmt.Printf("⚠️  %s 服务已在运行中 (PID: %d)\n", modeName, pid)
			os.Exit(1)
		}
	}

	if err := writePID(mode); err != nil {
		fmt.Printf("⚠️  无法写入 PID 文件: %v\n", err)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Println("\n🛑 正在停止服务...")
		removePID(mode)
		os.Exit(0)
	}()

	addr := fmt.Sprintf(":%d", *port)
	var mux http.Handler
	if *staticDir != "" {
		mux = server.NewWithMode(*staticDir, true, mode)
	} else {
		mux = server.NewWithEmbedAndMode(web.StaticFiles, true, mode)
	}

	printBanner(addr, mode)

	if err := http.ListenAndServe(addr, mux); err != nil {
		removePID(mode)
		log.Fatalf("server failed: %v", err)
	}
}

func stopServer(mode string) {
	pid := readPID(mode)
	if pid <= 0 {
		// 也尝试停止 strongSwan
		fmt.Println("🔄 停止 strongSwan...")
		exec.Command("ipsec", "stop").Run()
		fmt.Println("✅ IPsec 已停止")
		return
	}

	if !processExists(pid) {
		fmt.Printf("⚠️  PID %d 对应的进程不存在，清理 PID 文件\n", pid)
		removePID(mode)
		return
	}

	process, err := os.FindProcess(pid)
	if err != nil {
		fmt.Printf("❌ 无法找到进程: %v\n", err)
		return
	}

	if err := process.Signal(syscall.SIGTERM); err != nil {
		fmt.Printf("❌ 停止服务失败: %v\n", err)
		return
	}

	fmt.Printf("✅ 已发送停止信号到进程 (PID: %d)\n", pid)
	removePID(mode)

	// 停止 strongSwan
	exec.Command("ipsec", "stop").Run()
	fmt.Println("✅ IPsec 已停止")
}

func checkStatus() {
	modes := []string{"", "upf", "gnb"}
	for _, mode := range modes {
		pid := readPID(mode)
		modeName := "Web UI"
		if mode == "upf" {
			modeName = "UPF"
		} else if mode == "gnb" {
			modeName = "gNB"
		}

		if pid > 0 && processExists(pid) {
			fmt.Printf("🟢 %s 运行中 (PID: %d)\n", modeName, pid)
		}
	}

	// 显示 IPsec 状态
	fmt.Println()
	fmt.Println("📊 IPsec 状态:")
	statusCmd := exec.Command("ipsec", "status")
	statusCmd.Stdout = os.Stdout
	statusCmd.Stderr = os.Stderr
	statusCmd.Run()
}

func writePID(mode string) error {
	pf := getPidFile(mode)
	dir := filepath.Dir(pf)
	if dir != "." {
		os.MkdirAll(dir, 0755)
	}
	return os.WriteFile(pf, []byte(strconv.Itoa(os.Getpid())), 0644)
}

func readPID(mode string) int {
	suffix := ""
	if mode != "" {
		suffix = "-" + mode
	}
	for _, pf := range []string{
		fmt.Sprintf("/var/run/security-indicator%s.pid", suffix),
		fmt.Sprintf("./security-indicator%s.pid", suffix),
	} {
		data, err := os.ReadFile(pf)
		if err == nil {
			pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err == nil {
				return pid
			}
		}
	}
	return -1
}

func removePID(mode string) {
	suffix := ""
	if mode != "" {
		suffix = "-" + mode
	}
	os.Remove(fmt.Sprintf("/var/run/security-indicator%s.pid", suffix))
	os.Remove(fmt.Sprintf("./security-indicator%s.pid", suffix))
}

func processExists(pid int) bool {
	process, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = process.Signal(syscall.Signal(0))
	return err == nil
}

func printBanner(addr, mode string) {
	ips := collectIPs()
	modeName := "Web UI"
	modeIcon := "🌐"
	if mode == "upf" {
		modeName = "UPF 模式"
		modeIcon = "🖥️"
	} else if mode == "gnb" {
		modeName = "gNB 模式"
		modeIcon = "📶"
	} else if mode == "amf" {
		modeName = "AMF 模式"
		modeIcon = "🏢"
	} else if mode == "smf" {
		modeName = "SMF 模式"
		modeIcon = "🔧"
	}

	fmt.Println()
	fmt.Printf("%s Security Indication %s 正在启动...\n", modeIcon, modeName)
	fmt.Printf("   监听端口: %s\n", addr)
	fmt.Printf("   进程 PID: %d\n", os.Getpid())
	fmt.Println()
	fmt.Println("   访问地址:")
	for _, ip := range ips {
		fmt.Printf("     http://%s%s\n", ip, addr)
	}
	fmt.Println()

	if mode == "upf" {
		fmt.Println("   📝 操作步骤:")
		fmt.Println("      1. 打开上方 Web UI 地址")
		fmt.Println("      2. 配置 UPF IP、gNB IP、PSK")
		fmt.Println("      3. 点击「🖥️ 启动 UPF」")
		fmt.Println()
	} else if mode == "gnb" {
		fmt.Println("   📝 操作步骤:")
		fmt.Println("      1. 打开上方 Web UI 地址")
		fmt.Println("      2. 配置 gNB IP、UPF IP、PSK（与 UPF 端相同）")
		fmt.Println("      3. 点击「📶 启动 gNB」")
		fmt.Println()
	} else if mode == "amf" {
		fmt.Println("   📝 操作步骤:")
		fmt.Println("      1. 打开上方 Web UI 地址")
		fmt.Println("      2. 选择 N2 接口，配置 AMF IP、gNB IP、PSK")
		fmt.Println("      3. 点击「🏢 启动 AMF」")
		fmt.Println()
	} else if mode == "smf" {
		fmt.Println("   📝 操作步骤:")
		fmt.Println("      1. 打开上方 Web UI 地址")
		fmt.Println("      2. 选择 N4 接口，配置 SMF IP、UPF IP、PSK")
		fmt.Println("      3. 点击「🔧 启动 SMF」")
		fmt.Println()
	}

	fmt.Println("   停止服务: ./security-indicator stop")
	fmt.Println()
}

// checkAndInstallStrongSwan 检查并安装 strongSwan
func checkAndInstallStrongSwan() {
	// 检查 ipsec 命令是否存在
	_, err := exec.LookPath("ipsec")
	if err == nil {
		fmt.Println("✅ strongSwan 已安装")
		return
	}

	fmt.Println("⚠️  未检测到 strongSwan，正在自动安装...")

	// 检测包管理器并安装
	var installCmd *exec.Cmd

	// 尝试 apt (Debian/Ubuntu)
	if _, err := exec.LookPath("apt"); err == nil {
		fmt.Println("📦 使用 apt 安装 strongswan...")
		// 先更新
		updateCmd := exec.Command("apt", "update")
		updateCmd.Stdout = os.Stdout
		updateCmd.Stderr = os.Stderr
		updateCmd.Run()
		// 安装（非交互模式，自动保留现有配置）
		installCmd = exec.Command("apt", "install", "-y",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			"strongswan", "strongswan-pki")
		installCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	} else if _, err := exec.LookPath("yum"); err == nil {
		// 尝试 yum (CentOS/RHEL)
		fmt.Println("📦 使用 yum 安装 strongswan...")
		installCmd = exec.Command("yum", "install", "-y", "strongswan")
	} else if _, err := exec.LookPath("dnf"); err == nil {
		// 尝试 dnf (Fedora)
		fmt.Println("📦 使用 dnf 安装 strongswan...")
		installCmd = exec.Command("dnf", "install", "-y", "strongswan")
	} else if _, err := exec.LookPath("pacman"); err == nil {
		// 尝试 pacman (Arch)
		fmt.Println("📦 使用 pacman 安装 strongswan...")
		installCmd = exec.Command("pacman", "-S", "--noconfirm", "strongswan")
	} else {
		fmt.Println("❌ 无法自动安装 strongSwan，请手动安装:")
		fmt.Println("   Ubuntu/Debian: sudo apt install strongswan strongswan-pki")
		fmt.Println("   CentOS/RHEL:   sudo yum install strongswan")
		fmt.Println("   Fedora:        sudo dnf install strongswan")
		fmt.Println("   Arch:          sudo pacman -S strongswan")
		os.Exit(1)
	}

	installCmd.Stdout = os.Stdout
	installCmd.Stderr = os.Stderr
	if err := installCmd.Run(); err != nil {
		fmt.Printf("❌ 安装失败: %v\n", err)
		fmt.Println("   请尝试手动安装: sudo apt install strongswan strongswan-pki")
		os.Exit(1)
	}

	// 验证安装
	if _, err := exec.LookPath("ipsec"); err != nil {
		fmt.Println("❌ 安装后仍无法找到 ipsec 命令")
		os.Exit(1)
	}

	fmt.Println("✅ strongSwan 安装成功")
}

func collectIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{"127.0.0.1"}
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil || ip.IsLoopback() {
				continue
			}
			if strings.Contains(ip.String(), ":") {
				continue
			}
			ips = append(ips, ip.String())
		}
	}
	if len(ips) == 0 {
		return []string{"127.0.0.1"}
	}
	return ips
}
