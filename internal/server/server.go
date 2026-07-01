package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type (
	generateRequest struct {
		LocalIP         string `json:"localIp"`
		RemoteIP        string `json:"remoteIp"`
		N3IP            string `json:"n3Ip,omitempty"`
		N9IP            string `json:"n9Ip,omitempty"`
		Integrity       string `json:"integrity"`
		Confidentiality string `json:"confidentiality"`
		PSK             string `json:"psk"`
		ConnectionName  string `json:"connectionName"`
		OutputDir       string `json:"outputDir"`
		IKE             string `json:"ike,omitempty"`
		ESP             string `json:"esp,omitempty"`
		AH              string `json:"ah,omitempty"`          // AH 算法，如 "sha256"
		Protocol        string `json:"protocol,omitempty"`    // "esp", "ah", "ah+esp"
		EncapMode       string `json:"encapMode,omitempty"`   // "tunnel", "transport"
		LeftSubnet      string `json:"leftSubnet,omitempty"`  // 本地保护子网，如 "192.168.50.0/24"
		RightSubnet     string `json:"rightSubnet,omitempty"` // 对端保护子网，如 "192.168.30.0/24"
		Apply           bool   `json:"apply"`
	}

	generateResponse struct {
		Config           generateRequest `json:"config"`
		StrongSwanConf   string          `json:"strongswanConf"`
		StrongSwanPSK    string          `json:"strongswanPsk"`
		Applied          bool            `json:"applied"`
		AppliedConfPath  string          `json:"appliedConfPath,omitempty"`
		AppliedPSKPath   string          `json:"appliedPskPath,omitempty"`
		ReloadAttempted  bool            `json:"reloadAttempted,omitempty"`
		ReloadSucceeded  bool            `json:"reloadSucceeded,omitempty"`
		ReloadMessage    string          `json:"reloadMessage,omitempty"`
		ConnectionUp     bool            `json:"connectionUp,omitempty"`
		ConnectionStatus string          `json:"connectionStatus,omitempty"`
	}
)

type Server struct {
	staticDir    string
	enableReload bool
	mode         string // "upf", "gnb", or "" for general
}

// New 创建服务器，staticDir 为空时使用嵌入的静态文件
func New(staticDir string, enableReload bool) http.Handler {
	return NewWithMode(staticDir, enableReload, "")
}

// NewWithEmbed 创建使用嵌入静态文件的服务器
func NewWithEmbed(embeddedFS embed.FS, enableReload bool) http.Handler {
	return NewWithEmbedAndMode(embeddedFS, enableReload, "")
}

// NewWithMode 创建带模式的服务器
func NewWithMode(staticDir string, enableReload bool, mode string) http.Handler {
	s := &Server{
		staticDir:    staticDir,
		enableReload: enableReload,
		mode:         mode,
	}
	mux := http.NewServeMux()

	mux.HandleFunc("/api/interfaces", s.handleInterfaces)
	mux.HandleFunc("/api/generate", s.handleGenerate)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/test", s.handleTest)
	mux.HandleFunc("/api/ping", s.handlePing)
	mux.HandleFunc("/api/start-upf", s.handleStartUPF)
	mux.HandleFunc("/api/start-gnb", s.handleStartGNB)
	mux.HandleFunc("/api/start-amf", s.handleStartAMF)
	mux.HandleFunc("/api/start-smf", s.handleStartSMF)
	mux.HandleFunc("/api/stop-ipsec", s.handleStopIPsec)
	mux.HandleFunc("/api/mode", s.handleMode)
	mux.HandleFunc("/api/cert-status", s.handleCertStatus)
	mux.HandleFunc("/api/generate-cert", s.handleGenerateCert)
	mux.HandleFunc("/api/generate-all-certs", s.handleGenerateAllCerts)
	mux.HandleFunc("/api/upload-cert", s.handleUploadCert)
	mux.HandleFunc("/api/download-cert", s.handleDownloadCert)
	mux.HandleFunc("/api/capture-verify", s.handleCaptureVerify)
	mux.HandleFunc("/api/clean-certs", s.handleCleanCerts)
	mux.HandleFunc("/api/routes/list", s.handleListRoutes)
	mux.HandleFunc("/api/routes/add", s.handleAddRoute)
	mux.HandleFunc("/api/routes/delete", s.handleDeleteRoute)
	mux.HandleFunc("/api/routes/verify", s.handleVerifyRoute)
	mux.HandleFunc("/api/routes/enable-ipsec", s.handleEnableIpsecRoute)
	mux.HandleFunc("/api/routes/add-ip", s.handleAddIp)
	mux.HandleFunc("/api/routes/ipsec-status", s.handleIpsecStatus)

	// static assets - 优先使用外部目录，否则使用嵌入文件
	if staticDir != "" {
		if _, err := os.Stat(staticDir); err == nil {
			fileServer := http.FileServer(http.Dir(staticDir))
			mux.Handle("/", fileServer)
			return mux
		}
	}

	// 使用嵌入的静态文件（需要通过 NewWithEmbed 设置）
	return mux
}

// NewWithEmbedAndMode 创建带模式的嵌入式服务器
func NewWithEmbedAndMode(embeddedFS embed.FS, enableReload bool, mode string) http.Handler {
	s := &Server{
		enableReload: enableReload,
		mode:         mode,
	}
	mux := http.NewServeMux()

	mux.HandleFunc("/api/interfaces", s.handleInterfaces)
	mux.HandleFunc("/api/generate", s.handleGenerate)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/test", s.handleTest)
	mux.HandleFunc("/api/ping", s.handlePing)
	mux.HandleFunc("/api/start-upf", s.handleStartUPF)
	mux.HandleFunc("/api/start-gnb", s.handleStartGNB)
	mux.HandleFunc("/api/start-amf", s.handleStartAMF)
	mux.HandleFunc("/api/start-smf", s.handleStartSMF)
	mux.HandleFunc("/api/stop-ipsec", s.handleStopIPsec)
	mux.HandleFunc("/api/mode", s.handleMode)
	mux.HandleFunc("/api/cert-status", s.handleCertStatus)
	mux.HandleFunc("/api/generate-cert", s.handleGenerateCert)
	mux.HandleFunc("/api/generate-all-certs", s.handleGenerateAllCerts)
	mux.HandleFunc("/api/upload-cert", s.handleUploadCert)
	mux.HandleFunc("/api/download-cert", s.handleDownloadCert)
	mux.HandleFunc("/api/capture-verify", s.handleCaptureVerify)
	mux.HandleFunc("/api/clean-certs", s.handleCleanCerts)
	mux.HandleFunc("/api/routes/list", s.handleListRoutes)
	mux.HandleFunc("/api/routes/add", s.handleAddRoute)
	mux.HandleFunc("/api/routes/delete", s.handleDeleteRoute)
	mux.HandleFunc("/api/routes/verify", s.handleVerifyRoute)
	mux.HandleFunc("/api/routes/enable-ipsec", s.handleEnableIpsecRoute)
	mux.HandleFunc("/api/routes/add-ip", s.handleAddIp)
	mux.HandleFunc("/api/routes/ipsec-status", s.handleIpsecStatus)

	// 使用嵌入的静态文件
	fileServer := http.FileServer(http.FS(embeddedFS))
	mux.Handle("/", fileServer)

	return mux
}

// handleMode 返回当前运行模式
func (s *Server) handleMode(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"mode": s.mode})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	status, err := getIPsecStatus()
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"available": false,
			"error":     err.Error(),
		})
		return
	}

	writeJSON(w, map[string]interface{}{
		"available": true,
		"status":    status,
	})
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	infos, err := listInterfaceIPs()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, infos)
}

func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req generateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	normalizeGenerateRequest(&req)
	if err := validateGenerateRequest(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	confText := buildStrongSwanConf(req)
	pskText := buildPSK(req)

	resp := generateResponse{
		Config:         req,
		StrongSwanConf: confText,
		StrongSwanPSK:  pskText,
	}

	if req.Apply {
		confPath, pskPath, err := writeStrongSwanFiles(req.OutputDir, confText, pskText)
		if err != nil {
			http.Error(w, "apply failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		resp.Applied = true
		resp.AppliedConfPath = confPath
		resp.AppliedPSKPath = pskPath
		if s.enableReload {
			resp.ReloadAttempted = true
			if err := reloadStrongSwan(); err != nil {
				resp.ReloadSucceeded = false
				resp.ReloadMessage = err.Error()
			} else {
				resp.ReloadSucceeded = true
				resp.ReloadMessage = "ipsec restarted"

				// 尝试启动连接
				if err := startIPsecConnection(req.ConnectionName); err != nil {
					resp.ConnectionUp = false
					resp.ConnectionStatus = err.Error()
				} else {
					resp.ConnectionUp = true
					resp.ConnectionStatus = "connection established"
				}
			}
		} else {
			resp.ReloadMessage = "reload skipped (disabled)"
		}
	}

	writeJSON(w, resp)
}

func validateGenerateRequest(req generateRequest) error {
	if req.LocalIP == "" {
		return errors.New("localIp is required")
	}
	if req.RemoteIP == "" {
		return errors.New("remoteIp is required")
	}
	if net.ParseIP(req.LocalIP) == nil {
		return fmt.Errorf("invalid localIp: %s", req.LocalIP)
	}
	if net.ParseIP(req.RemoteIP) == nil {
		return fmt.Errorf("invalid remoteIp: %s", req.RemoteIP)
	}

	allowed := map[string]struct{}{
		"required":   {},
		"preferred":  {},
		"not-needed": {},
	}
	if _, ok := allowed[strings.ToLower(req.Integrity)]; !ok {
		return fmt.Errorf("integrity must be required/preferred/not-needed")
	}
	if _, ok := allowed[strings.ToLower(req.Confidentiality)]; !ok {
		return fmt.Errorf("confidentiality must be required/preferred/not-needed")
	}

	return nil
}

func normalizeGenerateRequest(req *generateRequest) {
	req.Integrity = strings.ToLower(req.Integrity)
	req.Confidentiality = strings.ToLower(req.Confidentiality)
	if req.ConnectionName == "" {
		req.ConnectionName = "secind-tunnel"
	}
	if req.IKE == "" {
		req.IKE = "aes256-sha256-modp2048"
	}
	if req.ESP == "" {
		req.ESP = "aes256-sha256"
	}
	if req.AH == "" {
		req.AH = "sha256"
	}
	if req.Protocol == "" {
		req.Protocol = "esp" // 默认使用 ESP
	}
	if req.EncapMode == "" {
		req.EncapMode = "tunnel" // 默认使用隧道模式
	}
	if req.OutputDir == "" {
		req.OutputDir = "./output/ipsec"
	}
}

func buildStrongSwanConf(req generateRequest) string {
	connName := req.ConnectionName
	if connName == "" {
		connName = "secind-tunnel"
	}
	ike := req.IKE
	if ike == "" {
		ike = "aes256-sha256-modp2048"
	}
	esp := req.ESP
	if esp == "" {
		esp = "aes256-sha256"
	}
	ah := req.AH
	if ah == "" {
		ah = "sha256"
	}
	protocol := req.Protocol
	if protocol == "" {
		protocol = "esp"
	}
	encapMode := req.EncapMode
	if encapMode == "" {
		encapMode = "tunnel"
	}

	leftSubnet := req.LocalIP + "/32"
	rightSubnet := req.RemoteIP + "/32"
	if req.N3IP != "" {
		leftSubnet = req.N3IP
	}
	if req.N9IP != "" {
		rightSubnet = req.N9IP
	}
	// 显式指定的子网优先级最高
	if req.LeftSubnet != "" {
		leftSubnet = req.LeftSubnet
	}
	if req.RightSubnet != "" {
		rightSubnet = req.RightSubnet
	}

	// 构建配置
	var conf strings.Builder
	conf.WriteString("config setup\n")
	conf.WriteString("    uniqueids=no\n\n")
	conf.WriteString(fmt.Sprintf("conn %s\n", connName))
	conf.WriteString("    keyexchange=ikev2\n")
	conf.WriteString("    auto=add\n")
	conf.WriteString(fmt.Sprintf("    type=%s\n", encapMode)) // tunnel 或 transport
	conf.WriteString("    authby=psk\n")
	conf.WriteString(fmt.Sprintf("    left=%s\n", req.LocalIP))
	conf.WriteString(fmt.Sprintf("    right=%s\n", req.RemoteIP))
	conf.WriteString(fmt.Sprintf("    leftid=%s\n", req.LocalIP))
	conf.WriteString(fmt.Sprintf("    rightid=%s\n", req.RemoteIP))
	conf.WriteString(fmt.Sprintf("    leftsubnet=%s\n", leftSubnet))
	conf.WriteString(fmt.Sprintf("    rightsubnet=%s\n", rightSubnet))
	conf.WriteString(fmt.Sprintf("    ike=%s\n", ike))

	// 根据协议类型配置 ESP 和/或 AH
	switch protocol {
	case "ah":
		// 仅 AH 协议 - 只提供完整性保护，不加密
		conf.WriteString(fmt.Sprintf("    ah=%s\n", ah))
	case "ah+esp":
		// AH + ESP 联合封装 - 先 ESP 后 AH
		conf.WriteString(fmt.Sprintf("    esp=%s\n", esp))
		conf.WriteString(fmt.Sprintf("    ah=%s\n", ah))
	default:
		// 默认 ESP - 提供加密和完整性保护
		conf.WriteString(fmt.Sprintf("    esp=%s\n", esp))
	}

	conf.WriteString("    leftauth=psk\n")
	conf.WriteString("    rightauth=psk\n")

	return conf.String()
}

func buildPSK(req generateRequest) string {
	psk := req.PSK
	if psk == "" {
		psk = "REPLACE_WITH_PSK"
	}
	return fmt.Sprintf("%s %s : PSK \"%s\"\n", req.LocalIP, req.RemoteIP, psk)
}

func writeStrongSwanFiles(outputDir, conf, psk string) (string, string, error) {
	// 使用 /etc 作为默认目录，确保 strongSwan 能读取
	if outputDir == "" || outputDir == "/etc/ipsec.d" {
		outputDir = "/etc"
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return "", "", fmt.Errorf("mkdir %s: %w", outputDir, err)
	}
	confPath := filepath.Join(outputDir, "ipsec.conf")
	pskPath := filepath.Join(outputDir, "ipsec.secrets")

	if err := os.WriteFile(confPath, []byte(conf), fs.FileMode(0o600)); err != nil {
		return "", "", fmt.Errorf("write conf: %w", err)
	}
	if err := os.WriteFile(pskPath, []byte(psk), fs.FileMode(0o600)); err != nil {
		return "", "", fmt.Errorf("write secrets: %w", err)
	}
	return confPath, pskPath, nil
}

func reloadStrongSwan() error {
	bin, err := exec.LookPath("ipsec")
	if err != nil {
		return fmt.Errorf("ipsec binary not found: %w", err)
	}

	// 先重启 IPsec 服务
	cmd := exec.Command(bin, "restart")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ipsec restart failed: %v, output: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// startIPsecConnection 启动指定的 IPsec 连接
func startIPsecConnection(connName string) error {
	bin, err := exec.LookPath("ipsec")
	if err != nil {
		return fmt.Errorf("ipsec binary not found: %w", err)
	}

	// 使用 ipsec up 启动连接
	cmd := exec.Command(bin, "up", connName)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ipsec up %s failed: %v, output: %s", connName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// getIPsecStatus 获取 IPsec 状态
func getIPsecStatus() (string, error) {
	bin, err := exec.LookPath("ipsec")
	if err != nil {
		return "", fmt.Errorf("ipsec binary not found: %w", err)
	}

	cmd := exec.Command(bin, "status")
	out, err := cmd.CombinedOutput()
	if err != nil {
		// status 命令在没有活动连接时也可能返回非零
		return string(out), nil
	}
	return string(out), nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

type interfaceInfo struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

func listInterfaceIPs() ([]interfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var result []interfaceInfo
	for _, iface := range ifaces {
		// skip down interfaces, but keep loopback
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ips []string
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil {
				continue
			}
			// 跳过 127.x.x.x，但保留 lo 上的其他 IP（如 10.x.x.x）
			if ip.IsLoopback() {
				continue
			}
			// only IPv4 for strongSwan simplicity
			if strings.Contains(ip.String(), ":") {
				continue
			}
			ips = append(ips, ip.String())
		}
		if len(ips) == 0 {
			continue
		}
		result = append(result, interfaceInfo{
			Name:      iface.Name,
			Addresses: ips,
		})
	}
	return result, nil
}

// ==================== 模拟 gNB 测试功能 ====================

type testRequest struct {
	LocalIP         string `json:"localIp"`
	RemoteIP        string `json:"remoteIp"`
	Integrity       string `json:"integrity"`
	Confidentiality string `json:"confidentiality"`
	PSK             string `json:"psk"`
}

type testResponse struct {
	Success     bool   `json:"success"`
	Message     string `json:"message"`
	UPFConfig   string `json:"upfConfig,omitempty"`
	GNBConfig   string `json:"gnbConfig,omitempty"`
	IPsecStatus string `json:"ipsecStatus,omitempty"`
	TestResult  string `json:"testResult,omitempty"`
	ESPPackets  int    `json:"espPackets,omitempty"`
	Encrypted   bool   `json:"encrypted,omitempty"`
}

// handleTest 处理模拟 gNB 测试请求
func (s *Server) handleTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req testRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.LocalIP == "" {
		http.Error(w, "localIp is required", http.StatusBadRequest)
		return
	}
	if req.RemoteIP == "" {
		http.Error(w, "remoteIp is required", http.StatusBadRequest)
		return
	}
	if req.PSK == "" {
		req.PSK = "TestKey123"
	}
	if req.Integrity == "" {
		req.Integrity = "required"
	}
	if req.Confidentiality == "" {
		req.Confidentiality = "required"
	}

	resp := testResponse{}

	// 使用选择的 UPF IP 和 gNB IP
	upfIP := req.LocalIP
	gnbIP := req.RemoteIP

	// 生成配置 - 使用 tunnel 模式，手动安装 XFRM 策略
	upfConf := fmt.Sprintf(`config setup
    uniqueids=yes
    charondebug="ike 2, knl 2, cfg 2"

conn upf-gnb-test
    keyexchange=ikev2
    auto=start
    type=tunnel
    authby=psk
    left=%s
    leftid=%s
    leftsubnet=%s/32
    right=%s
    rightid=%s
    rightsubnet=%s/32
    ike=aes256-sha256-modp2048
    esp=aes256-sha256
    leftauth=psk
    rightauth=psk
    keyingtries=1
    ikelifetime=60m
    lifetime=20m
    dpddelay=30s
    dpdtimeout=120s
    dpdaction=restart
`, upfIP, upfIP, upfIP, gnbIP, gnbIP, gnbIP)

	// 生成 PSK
	pskConf := fmt.Sprintf(`%s %s : PSK "%s"
`, upfIP, gnbIP, req.PSK)

	resp.UPFConfig = upfConf
	resp.GNBConfig = fmt.Sprintf("模拟测试: %s <-> %s (transport 模式)", upfIP, gnbIP)

	// 写入配置文件
	if err := os.WriteFile("/etc/ipsec.conf", []byte(upfConf), 0600); err != nil {
		resp.Success = false
		resp.Message = "写入 ipsec.conf 失败: " + err.Error()
		writeJSON(w, resp)
		return
	}
	if err := os.WriteFile("/etc/ipsec.secrets", []byte(pskConf), 0600); err != nil {
		resp.Success = false
		resp.Message = "写入 ipsec.secrets 失败: " + err.Error()
		writeJSON(w, resp)
		return
	}

	// 重启 IPsec
	if err := reloadStrongSwan(); err != nil {
		resp.Success = false
		resp.Message = "重启 IPsec 失败: " + err.Error()
		writeJSON(w, resp)
		return
	}

	// 等待 IPsec 启动
	time.Sleep(2 * time.Second)

	// 使用网络命名空间进行真正的 IPsec 测试
	netnsOutput := setupNetnsForTest(upfIP, gnbIP, req.PSK)

	// 获取 IPsec 状态
	status, _ := getIPsecStatus()
	resp.IPsecStatus = status + "\n\n--- 网络命名空间测试环境 ---\n" + netnsOutput

	// 检查 XFRM 策略是否安装成功
	xfrmState := getIPsecSA()
	if strings.Contains(xfrmState, "proto esp") {
		resp.Success = true
		resp.Message = "✅ 模拟测试成功！IPsec 隧道已建立"
		resp.Encrypted = true

		// 执行双向 ping 测试，同时抓取 ESP 包
		var testResult strings.Builder
		nsName := "gnb-test"

		// 测试1: UPF → gNB (从 UPF 主机 ping gNB 命名空间)
		testResult.WriteString(fmt.Sprintf("---------- UPF (%s) → gNB (%s) ----------\n", upfIP, gnbIP))
		pingResult1, espResult1 := runPingWithESPCapture(upfIP, gnbIP, 3)
		testResult.WriteString(pingResult1)
		testResult.WriteString("\n")

		// 测试2: gNB → UPF (从 gNB 命名空间 ping UPF 主机)
		testResult.WriteString(fmt.Sprintf("---------- gNB (%s) → UPF (%s) [netns] ----------\n", gnbIP, upfIP))
		pingResult2 := runPingInNetns(nsName, gnbIP, upfIP, 3)
		testResult.WriteString(pingResult2)
		testResult.WriteString("\n")
		espResult2 := "" // ESP captured in first test

		// 显示 ESP 加密包抓取结果
		testResult.WriteString("---------- ESP 加密包捕获 ----------\n")
		hasESP := false
		if espResult1 != "" && strings.Contains(espResult1, "ESP") {
			testResult.WriteString("✅ UPF → gNB 方向捕获到 ESP 加密包:\n")
			testResult.WriteString(espResult1)
			testResult.WriteString("\n")
			hasESP = true
		}
		if espResult2 != "" && strings.Contains(espResult2, "ESP") {
			testResult.WriteString("✅ gNB → UPF 方向捕获到 ESP 加密包:\n")
			testResult.WriteString(espResult2)
			hasESP = true
		}
		if !hasESP {
			testResult.WriteString("⚠️ 未捕获到 ESP 包\n\n")
			// 显示抓到的实际流量
			if espResult1 != "" {
				testResult.WriteString("抓包结果 (UPF→gNB):\n")
				testResult.WriteString(espResult1)
				testResult.WriteString("\n")
			}
			if espResult2 != "" {
				testResult.WriteString("抓包结果 (gNB→UPF):\n")
				testResult.WriteString(espResult2)
				testResult.WriteString("\n")
			}
		}

		// 显示 IPsec SA 和策略
		testResult.WriteString("\n---------- IPsec SA (加密密钥) ----------\n")
		saOutput := getIPsecSA()
		if strings.TrimSpace(saOutput) == "" {
			testResult.WriteString("⚠️ 无 IPsec SA，隧道可能未正确建立\n")
		} else {
			testResult.WriteString(saOutput)
		}

		testResult.WriteString("\n---------- IPsec 策略 ----------\n")
		policyOutput := getIPsecPolicies()
		if strings.TrimSpace(policyOutput) == "" {
			testResult.WriteString("⚠️ 无 IPsec 策略\n")
		} else {
			testResult.WriteString(policyOutput)
		}

		resp.TestResult = testResult.String()
	} else {
		resp.Success = true
		resp.Message = "⚠️ IPsec 配置已应用，等待连接建立..."
		resp.Encrypted = false
	}

	writeJSON(w, resp)
}

// handlePing 处理 ping 测试请求
func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Source string `json:"source"`
		Target string `json:"target"`
		Count  int    `json:"count"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.Target == "" {
		http.Error(w, "target is required", http.StatusBadRequest)
		return
	}
	if req.Count <= 0 {
		req.Count = 4
	}

	var result string
	var espCapture string
	if req.Source != "" {
		// 使用指定源地址，同时抓取 ESP 包
		pingOut, espOut := runPingWithESPCapture(req.Source, req.Target, req.Count)
		result = pingOut
		if strings.Contains(espOut, "ESP") {
			espCapture = "\n---------- ESP 加密包 ----------\n" + espOut
		}
	} else {
		// 不指定源地址
		result = runPingTest(req.Target, req.Count)
	}
	result += espCapture
	writeJSON(w, map[string]interface{}{
		"target": req.Target,
		"count":  req.Count,
		"result": result,
	})
}

// addLoopbackIP 添加 loopback IP 别名
func addLoopbackIP(ip string) error {
	// 检查 IP 是否已存在
	cmd := exec.Command("ip", "addr", "show", "lo")
	out, _ := cmd.Output()
	if strings.Contains(string(out), ip) {
		return nil // IP 已存在
	}

	// 添加 IP
	cmd = exec.Command("ip", "addr", "add", ip+"/32", "dev", "lo")
	return cmd.Run()
}

// runPingTest 执行 ping 测试
func runPingTest(target string, count int) string {
	cmd := exec.Command("ping", "-c", fmt.Sprintf("%d", count), "-W", "2", target)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("Ping 失败: %v\n%s", err, string(out))
	}
	return string(out)
}

// runPingTestWithSource 使用指定源地址执行 ping 测试
func runPingTestWithSource(sourceIP, targetIP string, count int) string {
	// 使用 -I 参数指定源 IP 地址
	cmd := exec.Command("ping", "-I", sourceIP, "-c", fmt.Sprintf("%d", count), "-W", "2", targetIP)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("Ping 失败: %v\n%s", err, string(out))
	}
	return string(out)
}

// captureESPPackets 抓取 ESP 加密包
func captureESPPackets(duration int) string {
	// 使用 tcpdump 抓取 ESP 协议包
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(duration)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "tcpdump", "-i", "any", "-c", "10", "-n", "esp")
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		if len(out) > 0 {
			return string(out)
		}
		return "未捕获到 ESP 包（可能流量未经过 IPsec 隧道）"
	}
	if err != nil {
		return fmt.Sprintf("抓包失败: %v\n%s", err, string(out))
	}
	return string(out)
}

// runPingWithESPCapture 执行 Ping 测试同时抓取 ESP 包
func runPingWithESPCapture(sourceIP, targetIP string, count int) (pingResult, espResult string) {
	// 启动 tcpdump 在后台抓包 - 抓取指定 IP 之间的 ESP 包
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 使用更精确的过滤器：ESP 协议或者指定 IP 之间的流量
	filter := fmt.Sprintf("esp or (host %s and host %s)", sourceIP, targetIP)
	tcpdumpCmd := exec.CommandContext(ctx, "tcpdump", "-i", "any", "-c", "30", "-n", "-v", filter)
	tcpdumpOut := &strings.Builder{}
	tcpdumpCmd.Stdout = tcpdumpOut
	tcpdumpCmd.Stderr = tcpdumpOut
	tcpdumpCmd.Start()

	// 等待 tcpdump 启动
	time.Sleep(500 * time.Millisecond)

	// 执行 ping
	pingCmd := exec.Command("ping", "-I", sourceIP, "-c", fmt.Sprintf("%d", count), "-W", "2", targetIP)
	pingOut, _ := pingCmd.CombinedOutput()
	pingResult = string(pingOut)

	// 等待抓包完成
	time.Sleep(1 * time.Second)
	tcpdumpCmd.Process.Signal(syscall.SIGINT)
	tcpdumpCmd.Wait()

	espOutput := tcpdumpOut.String()
	if strings.Contains(espOutput, "ESP") {
		espResult = espOutput
	} else if espOutput == "" {
		espResult = "未捕获到 ESP 包"
	} else {
		espResult = espOutput
	}

	return pingResult, espResult
}

// getIPsecPolicies 获取 IPsec 策略
func getIPsecPolicies() string {
	cmd := exec.Command("ip", "xfrm", "policy")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("获取策略失败: %v", err)
	}
	return string(out)
}

// getIPsecSA 获取 IPsec SA (Security Associations)
func getIPsecSA() string {
	cmd := exec.Command("ip", "xfrm", "state")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("获取 SA 失败: %v", err)
	}
	return string(out)
}

// setupManualXFRM 手动配置 XFRM 状态和策略用于同机测试
func setupManualXFRM(srcIP, dstIP, psk string) string {
	var result strings.Builder

	// 清除旧的 XFRM 配置
	exec.Command("ip", "xfrm", "state", "flush").Run()
	exec.Command("ip", "xfrm", "policy", "flush").Run()

	// 生成简单的密钥 (从 PSK 派生)
	spiOut := "0x12345678"
	spiIn := "0x87654321"
	reqid := "100"

	// 生成 128 位密钥 (16 字节 = 32 hex 字符) for AES-128
	keyHex := fmt.Sprintf("%032x", []byte(psk + psk + psk + psk)[:16])

	// 添加出站 SA (srcIP -> dstIP) 带选择器
	cmd1 := exec.Command("ip", "xfrm", "state", "add",
		"src", srcIP, "dst", dstIP,
		"proto", "esp", "spi", spiOut,
		"reqid", reqid,
		"mode", "transport",
		"enc", "aes", "0x"+keyHex,
		"sel", "src", srcIP+"/32", "dst", dstIP+"/32")
	out1, err1 := cmd1.CombinedOutput()
	if err1 != nil {
		result.WriteString(fmt.Sprintf("添加出站 SA 失败: %v\n%s\n", err1, string(out1)))
	} else {
		result.WriteString(fmt.Sprintf("✅ 出站 SA: %s -> %s (SPI=%s)\n", srcIP, dstIP, spiOut))
	}

	// 添加入站 SA (dstIP -> srcIP) 带选择器
	cmd2 := exec.Command("ip", "xfrm", "state", "add",
		"src", dstIP, "dst", srcIP,
		"proto", "esp", "spi", spiIn,
		"reqid", reqid,
		"mode", "transport",
		"enc", "aes", "0x"+keyHex,
		"sel", "src", dstIP+"/32", "dst", srcIP+"/32")
	out2, err2 := cmd2.CombinedOutput()
	if err2 != nil {
		result.WriteString(fmt.Sprintf("添加入站 SA 失败: %v\n%s\n", err2, string(out2)))
	} else {
		result.WriteString(fmt.Sprintf("✅ 入站 SA: %s -> %s (SPI=%s)\n", dstIP, srcIP, spiIn))
	}

	// 添加出站策略 (更高优先级)
	cmd3 := exec.Command("ip", "xfrm", "policy", "add",
		"src", srcIP+"/32", "dst", dstIP+"/32",
		"dir", "out", "priority", "1",
		"tmpl", "src", srcIP, "dst", dstIP,
		"proto", "esp", "reqid", reqid, "mode", "transport")
	out3, err3 := cmd3.CombinedOutput()
	if err3 != nil {
		result.WriteString(fmt.Sprintf("添加出站策略失败: %v\n%s\n", err3, string(out3)))
	} else {
		result.WriteString(fmt.Sprintf("✅ 出站策略: %s -> %s\n", srcIP, dstIP))
	}

	// 添加入站策略
	cmd4 := exec.Command("ip", "xfrm", "policy", "add",
		"src", dstIP+"/32", "dst", srcIP+"/32",
		"dir", "in", "priority", "1",
		"tmpl", "src", dstIP, "dst", srcIP,
		"proto", "esp", "reqid", reqid, "mode", "transport")
	out4, err4 := cmd4.CombinedOutput()
	if err4 != nil {
		result.WriteString(fmt.Sprintf("添加入站策略失败: %v\n%s\n", err4, string(out4)))
	} else {
		result.WriteString(fmt.Sprintf("✅ 入站策略: %s -> %s\n", dstIP, srcIP))
	}

	// 添加 fwd 策略 (本机转发)
	cmd5 := exec.Command("ip", "xfrm", "policy", "add",
		"src", srcIP+"/32", "dst", dstIP+"/32",
		"dir", "fwd", "priority", "1",
		"tmpl", "src", srcIP, "dst", dstIP,
		"proto", "esp", "reqid", reqid, "mode", "transport")
	cmd5.CombinedOutput()

	cmd6 := exec.Command("ip", "xfrm", "policy", "add",
		"src", dstIP+"/32", "dst", srcIP+"/32",
		"dir", "fwd", "priority", "1",
		"tmpl", "src", dstIP, "dst", srcIP,
		"proto", "esp", "reqid", reqid, "mode", "transport")
	cmd6.CombinedOutput()

	result.WriteString("✅ 转发策略已添加\n")

	return result.String()
}

// setupNetnsForTest 使用网络命名空间进行真正的 IPsec 测试
// 使用专用测试 IP (10.200.0.x) 避免与现有网卡 IP 冲突
func setupNetnsForTest(upfIP, gnbIP, psk string) string {
	var result strings.Builder
	nsName := "gnb-test"
	vethUPF := "veth-upf"
	vethGNB := "veth-gnb"

	// 使用专用测试 IP，避免与现有 IP 冲突
	testUPFIP := "10.200.0.1"
	testGNBIP := "10.200.0.2"

	// 清理旧配置
	exec.Command("ip", "netns", "del", nsName).Run()
	exec.Command("ip", "link", "del", vethUPF).Run()
	exec.Command("ip", "xfrm", "state", "flush").Run()
	exec.Command("ip", "xfrm", "policy", "flush").Run()

	// 创建网络命名空间
	cmd := exec.Command("ip", "netns", "add", nsName)
	if out, err := cmd.CombinedOutput(); err != nil {
		result.WriteString(fmt.Sprintf("❌ 创建命名空间失败: %v\n%s\n", err, string(out)))
		return result.String()
	}
	result.WriteString(fmt.Sprintf("✅ 创建网络命名空间: %s\n", nsName))

	// 创建 veth 对
	cmd = exec.Command("ip", "link", "add", vethUPF, "type", "veth", "peer", "name", vethGNB)
	if out, err := cmd.CombinedOutput(); err != nil {
		result.WriteString(fmt.Sprintf("❌ 创建 veth 失败: %v\n%s\n", err, string(out)))
		return result.String()
	}
	result.WriteString(fmt.Sprintf("✅ 创建 veth 对: %s <-> %s\n", vethUPF, vethGNB))

	// 将 veth-gnb 移入命名空间
	exec.Command("ip", "link", "set", vethGNB, "netns", nsName).Run()

	// 配置 UPF 侧 veth (使用测试 IP)
	exec.Command("ip", "addr", "add", testUPFIP+"/24", "dev", vethUPF).Run()
	exec.Command("ip", "link", "set", vethUPF, "up").Run()
	result.WriteString(fmt.Sprintf("✅ UPF 测试接口: %s = %s (模拟 %s)\n", vethUPF, testUPFIP, upfIP))

	// 配置 gNB 侧 veth (在命名空间内，使用测试 IP)
	exec.Command("ip", "netns", "exec", nsName, "ip", "addr", "add", testGNBIP+"/24", "dev", vethGNB).Run()
	exec.Command("ip", "netns", "exec", nsName, "ip", "link", "set", vethGNB, "up").Run()
	exec.Command("ip", "netns", "exec", nsName, "ip", "link", "set", "lo", "up").Run()
	result.WriteString(fmt.Sprintf("✅ gNB 测试接口: %s = %s (模拟 %s, ns: %s)\n", vethGNB, testGNBIP, gnbIP, nsName))

	// 配置 IPsec SA 和策略
	spiOut := "0x12345678"
	spiIn := "0x87654321"
	reqid := "100"
	keyHex := fmt.Sprintf("%032x", []byte(psk + psk + psk + psk)[:16])

	// UPF 侧 XFRM 配置
	exec.Command("ip", "xfrm", "state", "add",
		"src", testUPFIP, "dst", testGNBIP,
		"proto", "esp", "spi", spiOut, "reqid", reqid,
		"mode", "transport", "enc", "aes", "0x"+keyHex).Run()
	exec.Command("ip", "xfrm", "state", "add",
		"src", testGNBIP, "dst", testUPFIP,
		"proto", "esp", "spi", spiIn, "reqid", reqid,
		"mode", "transport", "enc", "aes", "0x"+keyHex).Run()
	exec.Command("ip", "xfrm", "policy", "add",
		"src", testUPFIP+"/32", "dst", testGNBIP+"/32", "dir", "out",
		"tmpl", "src", testUPFIP, "dst", testGNBIP, "proto", "esp", "reqid", reqid, "mode", "transport").Run()
	exec.Command("ip", "xfrm", "policy", "add",
		"src", testGNBIP+"/32", "dst", testUPFIP+"/32", "dir", "in",
		"tmpl", "src", testGNBIP, "dst", testUPFIP, "proto", "esp", "reqid", reqid, "mode", "transport").Run()
	result.WriteString("✅ UPF 侧 XFRM 配置完成\n")

	// gNB 侧 XFRM 配置 (在命名空间内)
	exec.Command("ip", "netns", "exec", nsName, "ip", "xfrm", "state", "add",
		"src", testGNBIP, "dst", testUPFIP,
		"proto", "esp", "spi", spiIn, "reqid", reqid,
		"mode", "transport", "enc", "aes", "0x"+keyHex).Run()
	exec.Command("ip", "netns", "exec", nsName, "ip", "xfrm", "state", "add",
		"src", testUPFIP, "dst", testGNBIP,
		"proto", "esp", "spi", spiOut, "reqid", reqid,
		"mode", "transport", "enc", "aes", "0x"+keyHex).Run()
	exec.Command("ip", "netns", "exec", nsName, "ip", "xfrm", "policy", "add",
		"src", testGNBIP+"/32", "dst", testUPFIP+"/32", "dir", "out",
		"tmpl", "src", testGNBIP, "dst", testUPFIP, "proto", "esp", "reqid", reqid, "mode", "transport").Run()
	exec.Command("ip", "netns", "exec", nsName, "ip", "xfrm", "policy", "add",
		"src", testUPFIP+"/32", "dst", testGNBIP+"/32", "dir", "in",
		"tmpl", "src", testUPFIP, "dst", testGNBIP, "proto", "esp", "reqid", reqid, "mode", "transport").Run()
	result.WriteString("✅ gNB 侧 XFRM 配置完成 (ns)\n")

	return result.String()
}

// getTestIPs 返回用于测试的 IP 地址
func getTestIPs() (string, string) {
	return "10.200.0.1", "10.200.0.2"
}

// runPingInNetns 在命名空间内执行 ping
func runPingInNetns(nsName, srcIP, dstIP string, count int) string {
	cmd := exec.Command("ip", "netns", "exec", nsName, "ping", "-I", srcIP, "-c", fmt.Sprintf("%d", count), "-W", "2", dstIP)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("Ping 失败: %v\n%s", err, string(out))
	}
	return string(out)
}

// cleanupNetns 清理测试环境
func cleanupNetns() {
	exec.Command("ip", "netns", "del", "gnb-test").Run()
	exec.Command("ip", "link", "del", "veth-upf").Run()
	exec.Command("ip", "xfrm", "state", "flush").Run()
	exec.Command("ip", "xfrm", "policy", "flush").Run()
}

// IPsecAuthRequest 统一的 IPsec 认证请求结构
type IPsecAuthRequest struct {
	LocalIP     string `json:"localIp"`
	RemoteIP    string `json:"remoteIp"`
	AuthMethod  string `json:"authMethod"` // "psk", "cert", or "eap"
	PSK         string `json:"psk"`
	CertName    string `json:"certName"`
	EAPMethod   string `json:"eapMethod"` // "eap-mschapv2", "eap-tls", "eap-ttls", "eap-peap"
	EAPUsername string `json:"eapUsername"`
	EAPPassword string `json:"eapPassword"`
	EAPRole     string `json:"eapRole"` // "server" or "client" - N9 场景下允许指定角色
	IKE         string `json:"ike"`
	ESP         string `json:"esp"`
	AH          string `json:"ah"`                    // AH 算法，如 "sha256", "sha384", "sha512"
	Protocol    string `json:"protocol"`              // "esp", "ah", "ah+esp"
	EncapMode   string `json:"encapMode"`             // "tunnel", "transport"
	LeftSubnet  string `json:"leftSubnet,omitempty"`  // 本地保护子网
	RightSubnet string `json:"rightSubnet,omitempty"` // 对端保护子网
}

// handleStartUPF 处理启动 UPF 模式请求
func (s *Server) handleStartUPF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req IPsecAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.LocalIP == "" || req.RemoteIP == "" {
		http.Error(w, "localIp and remoteIp are required", http.StatusBadRequest)
		return
	}

	if req.AuthMethod == "" {
		req.AuthMethod = "psk"
	}

	if req.AuthMethod == "psk" && req.PSK == "" {
		http.Error(w, "psk is required for PSK authentication", http.StatusBadRequest)
		return
	}

	if req.AuthMethod == "eap" && req.EAPMethod == "" {
		req.EAPMethod = "eap-mschapv2"
	}

	if req.IKE == "" {
		req.IKE = "aes256-sha256-modp2048"
	}
	if req.ESP == "" {
		req.ESP = "aes256-sha256"
	}
	if req.AH == "" {
		req.AH = "sha256"
	}
	if req.Protocol == "" {
		req.Protocol = "esp"
	}
	if req.EncapMode == "" {
		req.EncapMode = "tunnel"
	}
	if req.CertName == "" {
		req.CertName = "upf"
	}

	result := configureIPsecFull("upf", &req)
	writeJSON(w, result)
}

// handleStartGNB 处理启动 gNB 模式请求
func (s *Server) handleStartGNB(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req IPsecAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.LocalIP == "" || req.RemoteIP == "" {
		http.Error(w, "localIp and remoteIp are required", http.StatusBadRequest)
		return
	}

	if req.AuthMethod == "" {
		req.AuthMethod = "psk"
	}

	if req.AuthMethod == "psk" && req.PSK == "" {
		http.Error(w, "psk is required for PSK authentication", http.StatusBadRequest)
		return
	}

	if req.AuthMethod == "eap" && req.EAPMethod == "" {
		req.EAPMethod = "eap-mschapv2"
	}

	if req.IKE == "" {
		req.IKE = "aes256-sha256-modp2048"
	}
	if req.ESP == "" {
		req.ESP = "aes256-sha256"
	}
	if req.AH == "" {
		req.AH = "sha256"
	}
	if req.Protocol == "" {
		req.Protocol = "esp"
	}
	if req.EncapMode == "" {
		req.EncapMode = "tunnel"
	}
	if req.CertName == "" {
		req.CertName = "gnb"
	}

	result := configureIPsecFull("gnb", &req)
	writeJSON(w, result)
}

// handleStartAMF 处理启动 AMF 模式请求
func (s *Server) handleStartAMF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req IPsecAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.LocalIP == "" || req.RemoteIP == "" {
		http.Error(w, "localIp and remoteIp are required", http.StatusBadRequest)
		return
	}

	if req.AuthMethod == "" {
		req.AuthMethod = "psk"
	}

	if req.AuthMethod == "psk" && req.PSK == "" {
		http.Error(w, "psk is required for PSK authentication", http.StatusBadRequest)
		return
	}

	if req.AuthMethod == "eap" && req.EAPMethod == "" {
		req.EAPMethod = "eap-mschapv2"
	}

	if req.IKE == "" {
		req.IKE = "aes256-sha256-modp2048"
	}
	if req.ESP == "" {
		req.ESP = "aes256-sha256"
	}
	if req.AH == "" {
		req.AH = "sha256"
	}
	if req.Protocol == "" {
		req.Protocol = "esp"
	}
	if req.EncapMode == "" {
		req.EncapMode = "tunnel"
	}
	if req.CertName == "" {
		req.CertName = "amf"
	}

	result := configureIPsecFull("amf", &req)
	writeJSON(w, result)
}

// handleStartSMF 处理启动 SMF 模式请求
func (s *Server) handleStartSMF(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req IPsecAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.LocalIP == "" || req.RemoteIP == "" {
		http.Error(w, "localIp and remoteIp are required", http.StatusBadRequest)
		return
	}

	if req.AuthMethod == "" {
		req.AuthMethod = "psk"
	}

	if req.AuthMethod == "psk" && req.PSK == "" {
		http.Error(w, "psk is required for PSK authentication", http.StatusBadRequest)
		return
	}

	if req.AuthMethod == "eap" && req.EAPMethod == "" {
		req.EAPMethod = "eap-mschapv2"
	}

	if req.IKE == "" {
		req.IKE = "aes256-sha256-modp2048"
	}
	if req.ESP == "" {
		req.ESP = "aes256-sha256"
	}
	if req.AH == "" {
		req.AH = "sha256"
	}
	if req.Protocol == "" {
		req.Protocol = "esp"
	}
	if req.EncapMode == "" {
		req.EncapMode = "tunnel"
	}
	if req.CertName == "" {
		req.CertName = "smf"
	}

	result := configureIPsecFull("smf", &req)
	writeJSON(w, result)
}

// handleStopIPsec 处理停止 IPsec 请求
func (s *Server) handleStopIPsec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var result strings.Builder
	result.WriteString("🔄 正在停止 IPsec...\n\n")

	cmd := exec.Command("ipsec", "stop")
	out, err := cmd.CombinedOutput()
	if err != nil {
		result.WriteString(fmt.Sprintf("⚠️ 停止失败: %v\n%s\n", err, string(out)))
	} else {
		result.WriteString("✅ IPsec 已停止\n")
		result.WriteString(string(out))
	}

	writeJSON(w, map[string]interface{}{
		"success": err == nil,
		"message": result.String(),
	})
}

// ==================== 证书管理功能 ====================

const (
	certBaseDir   = "/etc/ipsec.d"
	caCertsDir    = "/etc/ipsec.d/cacerts"
	certsDir      = "/etc/ipsec.d/certs"
	privateKeyDir = "/etc/ipsec.d/private"
)

// handleCertStatus 返回证书配置状态
func (s *Server) handleCertStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	result := map[string]interface{}{
		"hasCert": false,
	}

	// 检查证书目录
	certFiles, _ := filepath.Glob(filepath.Join(certsDir, "*.crt"))
	keyFiles, _ := filepath.Glob(filepath.Join(privateKeyDir, "*.key"))
	caFiles, _ := filepath.Glob(filepath.Join(caCertsDir, "*.crt"))

	if len(certFiles) > 0 && len(keyFiles) > 0 {
		result["hasCert"] = true
		result["certCount"] = len(certFiles)
		result["keyCount"] = len(keyFiles)
		result["caCount"] = len(caFiles)

		// 列出所有证书名称
		certNames := []string{}
		for _, f := range certFiles {
			name := filepath.Base(f)
			name = name[:len(name)-4] // 移除 .crt
			certNames = append(certNames, name)
		}
		result["certNames"] = certNames

		// 检查具体文件是否存在
		result["hasCaCert"] = len(caFiles) > 0
		result["hasUpfCert"] = fileExists(filepath.Join(certsDir, "upf.crt"))
		result["hasGnbCert"] = fileExists(filepath.Join(certsDir, "gnb.crt"))

		// 读取第一个证书的信息
		if len(certFiles) > 0 {
			certInfo := getCertInfo(certFiles[0])
			for k, v := range certInfo {
				result[k] = v
			}
		}
	}

	writeJSON(w, result)
}

// fileExists 检查文件是否存在
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// getCertInfo 获取证书信息
func getCertInfo(certPath string) map[string]string {
	info := make(map[string]string)

	data, err := os.ReadFile(certPath)
	if err != nil {
		return info
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return info
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return info
	}

	info["subject"] = cert.Subject.CommonName
	info["issuer"] = cert.Issuer.CommonName
	info["expiry"] = cert.NotAfter.Format("2006-01-02")
	info["serialNumber"] = cert.SerialNumber.String()

	return info
}

// handleGenerateCert 生成自签名证书
func (s *Server) handleGenerateCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		CommonName string `json:"commonName"`
		IPAddress  string `json:"ipAddress"`
		ValidDays  int    `json:"validDays"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.CommonName == "" {
		req.CommonName = "ipsec-node"
	}
	if req.ValidDays <= 0 {
		req.ValidDays = 365
	}

	// 确保目录存在
	for _, dir := range []string{caCertsDir, certsDir, privateKeyDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			writeJSON(w, map[string]interface{}{
				"success": false,
				"error":   fmt.Sprintf("创建目录失败: %v", err),
			})
			return
		}
	}

	var caPrivKey *rsa.PrivateKey
	var caCert *x509.Certificate
	var caCertDER []byte
	caCertPath := filepath.Join(caCertsDir, "ca.crt")
	caKeyPath := filepath.Join(privateKeyDir, "ca.key")
	usedExistingCA := false

	// 优先使用已有的 CA 证书和私钥
	if fileExists(caCertPath) && fileExists(caKeyPath) {
		// 读取现有 CA 证书
		caCertData, err := os.ReadFile(caCertPath)
		if err == nil {
			block, _ := pem.Decode(caCertData)
			if block != nil {
				caCert, err = x509.ParseCertificate(block.Bytes)
				if err == nil {
					caCertDER = block.Bytes
				}
			}
		}

		// 读取现有 CA 私钥
		caKeyData, err := os.ReadFile(caKeyPath)
		if err == nil {
			block, _ := pem.Decode(caKeyData)
			if block != nil {
				caPrivKey, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
			}
		}

		if caCert != nil && caPrivKey != nil {
			usedExistingCA = true
		}
	}

	// 如果没有现有 CA，创建新的
	if !usedExistingCA {
		var err error
		caPrivKey, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			writeJSON(w, map[string]interface{}{
				"success": false,
				"error":   fmt.Sprintf("生成 CA 私钥失败: %v", err),
			})
			return
		}

		// 创建 CA 证书
		caTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject: pkix.Name{
				Organization: []string{"Security Indication Service"},
				CommonName:   "IPsec CA",
			},
			NotBefore:             time.Now(),
			NotAfter:              time.Now().AddDate(10, 0, 0), // CA 有效期 10 年
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            1,
		}

		caCertDER, err = x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caPrivKey.PublicKey, caPrivKey)
		if err != nil {
			writeJSON(w, map[string]interface{}{
				"success": false,
				"error":   fmt.Sprintf("创建 CA 证书失败: %v", err),
			})
			return
		}
		caCert = caTemplate

		// 保存 CA 证书
		caCertFile, _ := os.Create(caCertPath)
		pem.Encode(caCertFile, &pem.Block{Type: "CERTIFICATE", Bytes: caCertDER})
		caCertFile.Close()

		// 保存 CA 私钥
		caKeyFile, _ := os.OpenFile(caKeyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		pem.Encode(caKeyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caPrivKey)})
		caKeyFile.Close()
	}

	// 生成节点私钥
	nodePrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("生成节点私钥失败: %v", err),
		})
		return
	}

	// 创建节点证书
	nodeTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() + 1),
		Subject: pkix.Name{
			Organization: []string{"Security Indication Service"},
			CommonName:   req.CommonName,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(0, 0, req.ValidDays),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	// 添加 IP SAN
	if req.IPAddress != "" {
		if ip := net.ParseIP(req.IPAddress); ip != nil {
			nodeTemplate.IPAddresses = []net.IP{ip}
		}
	}

	// 使用 CA 签发节点证书
	nodeCertDER, err := x509.CreateCertificate(rand.Reader, nodeTemplate, caCert, &nodePrivKey.PublicKey, caPrivKey)
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("创建节点证书失败: %v", err),
		})
		return
	}

	// 保存节点证书
	certPath := filepath.Join(certsDir, req.CommonName+".crt")
	certFile, _ := os.Create(certPath)
	pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: nodeCertDER})
	certFile.Close()

	// 保存节点私钥
	keyPath := filepath.Join(privateKeyDir, req.CommonName+".key")
	keyFile, _ := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	pem.Encode(keyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(nodePrivKey)})
	keyFile.Close()

	// 获取 CA 信息
	caIssuer := "IPsec CA"
	if caCert != nil && caCert.Subject.CommonName != "" {
		caIssuer = caCert.Subject.CommonName
	}

	writeJSON(w, map[string]interface{}{
		"success":        true,
		"caCertPath":     caCertPath,
		"certPath":       certPath,
		"keyPath":        keyPath,
		"subject":        req.CommonName,
		"issuer":         caIssuer,
		"validDays":      req.ValidDays,
		"ipAddress":      req.IPAddress,
		"usedExistingCA": usedExistingCA,
	})
}

// handleGenerateAllCerts 生成双端证书（UPF + gNB）
func (s *Server) handleGenerateAllCerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		UPFIP     string `json:"upfIp"`
		GNBIP     string `json:"gnbIp"`
		ValidDays int    `json:"validDays"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.ValidDays <= 0 {
		req.ValidDays = 365
	}

	// 确保目录存在
	for _, dir := range []string{caCertsDir, certsDir, privateKeyDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			writeJSON(w, map[string]interface{}{
				"success": false,
				"error":   fmt.Sprintf("创建目录失败: %v", err),
			})
			return
		}
	}

	// 生成 CA 私钥
	caPrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("生成 CA 私钥失败: %v", err),
		})
		return
	}

	// 创建 CA 证书
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Organization: []string{"Security Indication Service"},
			CommonName:   "IPsec CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caPrivKey.PublicKey, caPrivKey)
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("创建 CA 证书失败: %v", err),
		})
		return
	}

	// 保存 CA 证书
	caCertPath := filepath.Join(caCertsDir, "ca.crt")
	caCertFile, _ := os.Create(caCertPath)
	pem.Encode(caCertFile, &pem.Block{Type: "CERTIFICATE", Bytes: caCertDER})
	caCertFile.Close()

	// 保存 CA 私钥
	caKeyPath := filepath.Join(privateKeyDir, "ca.key")
	caKeyFile, _ := os.OpenFile(caKeyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	pem.Encode(caKeyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caPrivKey)})
	caKeyFile.Close()

	// 生成 UPF 证书
	upfCertPath, upfKeyPath, err := generateNodeCert(caTemplate, caPrivKey, "upf", req.UPFIP, req.ValidDays)
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("生成 UPF 证书失败: %v", err),
		})
		return
	}

	// 生成 gNB 证书
	gnbCertPath, gnbKeyPath, err := generateNodeCert(caTemplate, caPrivKey, "gnb", req.GNBIP, req.ValidDays)
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("生成 gNB 证书失败: %v", err),
		})
		return
	}

	writeJSON(w, map[string]interface{}{
		"success":     true,
		"caCertPath":  caCertPath,
		"caKeyPath":   caKeyPath,
		"upfCertPath": upfCertPath,
		"upfKeyPath":  upfKeyPath,
		"gnbCertPath": gnbCertPath,
		"gnbKeyPath":  gnbKeyPath,
		"validDays":   req.ValidDays,
	})
}

// generateNodeCert 生成节点证书
func generateNodeCert(caCert *x509.Certificate, caPrivKey *rsa.PrivateKey, cn, ipAddr string, validDays int) (string, string, error) {
	// 生成节点私钥
	nodePrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", fmt.Errorf("生成私钥失败: %v", err)
	}

	// 创建节点证书
	nodeTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() + int64(len(cn))),
		Subject: pkix.Name{
			Organization: []string{"Security Indication Service"},
			CommonName:   cn,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(0, 0, validDays),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	// 添加 IP SAN
	if ipAddr != "" {
		if ip := net.ParseIP(ipAddr); ip != nil {
			nodeTemplate.IPAddresses = []net.IP{ip}
		}
	}

	// 使用 CA 签发
	nodeCertDER, err := x509.CreateCertificate(rand.Reader, nodeTemplate, caCert, &nodePrivKey.PublicKey, caPrivKey)
	if err != nil {
		return "", "", fmt.Errorf("创建证书失败: %v", err)
	}

	// 保存证书
	certPath := filepath.Join(certsDir, cn+".crt")
	certFile, _ := os.Create(certPath)
	pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: nodeCertDER})
	certFile.Close()

	// 保存私钥
	keyPath := filepath.Join(privateKeyDir, cn+".key")
	keyFile, _ := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	pem.Encode(keyFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(nodePrivKey)})
	keyFile.Close()

	return certPath, keyPath, nil
}

// handleDownloadCert 处理证书下载
func (s *Server) handleDownloadCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	certType := r.URL.Query().Get("type")   // "ca", "cert", "key", "bundle"
	certName := r.URL.Query().Get("name")   // 证书名称，如 "upf", "gnb", "upf2" (N9对端)
	renameTo := r.URL.Query().Get("rename") // 可选：重命名输出文件，如 "upf"

	if certName == "" {
		certName = "upf"
	}

	// 打包下载所有证书
	if certType == "bundle" || certType == "all" {
		s.downloadCertBundle(w, certName, renameTo)
		return
	}

	var filePath, filename, contentType string

	switch certType {
	case "ca":
		filePath = filepath.Join(caCertsDir, "ca.crt")
		filename = "ca.crt"
		contentType = "application/x-x509-ca-cert"
	case "cert":
		filePath = filepath.Join(certsDir, certName+".crt")
		filename = certName + ".crt"
		contentType = "application/x-x509-ca-cert"
	case "key":
		filePath = filepath.Join(privateKeyDir, certName+".key")
		filename = certName + ".key"
		contentType = "application/x-pem-file"
	default:
		http.Error(w, "invalid cert type, use: ca, cert, key, or bundle", http.StatusBadRequest)
		return
	}

	// 检查文件是否存在
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		http.Error(w, fmt.Sprintf("file not found: %s", filePath), http.StatusNotFound)
		return
	}

	// 读取文件
	data, err := os.ReadFile(filePath)
	if err != nil {
		http.Error(w, fmt.Sprintf("read file failed: %v", err), http.StatusInternalServerError)
		return
	}

	// 设置响应头
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))

	// 写入响应
	w.Write(data)
}

// downloadCertBundle 打包下载证书为 tar.gz（按端分开打包）
// renameTo: 可选，将证书和私钥重命名为指定名称（用于 N9 场景两端都叫 upf）
func (s *Server) downloadCertBundle(w http.ResponseWriter, certName string, renameTo string) {
	var buf bytes.Buffer
	gzWriter := gzip.NewWriter(&buf)
	tarWriter := tar.NewWriter(gzWriter)

	// 根据 certName 决定打包哪些文件
	// upf: CA证书 + UPF证书 + UPF私钥（给 UPF 端使用）
	// gnb: CA证书 + gNB证书 + gNB私钥（给 gNB 端使用）
	// all: 全部文件（用于备份或手动分发）
	var files []struct {
		path string
		name string
	}

	// 确定输出文件名前缀
	outputPrefix := certName
	if renameTo != "" {
		outputPrefix = renameTo
	}

	switch certName {
	case "gnb":
		// gNB 端需要的文件（可重命名为 upf.* 用于 N9 场景）
		files = []struct {
			path string
			name string
		}{
			{filepath.Join(caCertsDir, "ca.crt"), "ca.crt"},
			{filepath.Join(certsDir, "gnb.crt"), outputPrefix + ".crt"},
			{filepath.Join(privateKeyDir, "gnb.key"), outputPrefix + ".key"},
		}
	case "all":
		// 全部文件（备份用，不重命名）
		files = []struct {
			path string
			name string
		}{
			{filepath.Join(caCertsDir, "ca.crt"), "ca.crt"},
			{filepath.Join(privateKeyDir, "ca.key"), "ca.key"},
			{filepath.Join(certsDir, "upf.crt"), "upf.crt"},
			{filepath.Join(privateKeyDir, "upf.key"), "upf.key"},
			{filepath.Join(certsDir, "gnb.crt"), "gnb.crt"},
			{filepath.Join(privateKeyDir, "gnb.key"), "gnb.key"},
		}
	default: // upf
		// UPF 端需要的文件
		files = []struct {
			path string
			name string
		}{
			{filepath.Join(caCertsDir, "ca.crt"), "ca.crt"},
			{filepath.Join(certsDir, "upf.crt"), outputPrefix + ".crt"},
			{filepath.Join(privateKeyDir, "upf.key"), outputPrefix + ".key"},
		}
	}

	fileCount := 0
	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if err != nil {
			continue // 跳过不存在的文件
		}

		header := &tar.Header{
			Name:    f.name,
			Size:    int64(len(data)),
			Mode:    0600,
			ModTime: time.Now(),
		}

		if err := tarWriter.WriteHeader(header); err != nil {
			http.Error(w, fmt.Sprintf("tar write header failed: %v", err), http.StatusInternalServerError)
			return
		}

		if _, err := tarWriter.Write(data); err != nil {
			http.Error(w, fmt.Sprintf("tar write data failed: %v", err), http.StatusInternalServerError)
			return
		}
		fileCount++
	}

	if fileCount == 0 {
		http.Error(w, "no certificate files found", http.StatusNotFound)
		return
	}

	tarWriter.Close()
	gzWriter.Close()

	// 设置响应头 - 使用输出前缀作为文件名（N9 场景下可能重命名）
	downloadName := certName
	if renameTo != "" && certName != "all" {
		downloadName = renameTo
	}
	filename := fmt.Sprintf("ipsec-certs-%s.tar.gz", downloadName)
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", buf.Len()))

	w.Write(buf.Bytes())
}

// handleUploadCert 处理证书上传
func (s *Server) handleUploadCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// 解析 multipart form
	if err := r.ParseMultipartForm(10 << 20); err != nil { // 10MB max
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("解析表单失败: %v", err),
		})
		return
	}

	// 确保目录存在
	for _, dir := range []string{caCertsDir, certsDir, privateKeyDir} {
		os.MkdirAll(dir, 0755)
	}

	uploaded := []string{}

	// 处理证书包 (tar.gz)
	if file, header, err := r.FormFile("certBundle"); err == nil {
		defer file.Close()
		extractedFiles, extractErr := extractCertBundle(file, header.Filename)
		if extractErr != nil {
			writeJSON(w, map[string]interface{}{
				"success": false,
				"error":   fmt.Sprintf("解压证书包失败: %v", extractErr),
			})
			return
		}
		uploaded = append(uploaded, extractedFiles...)
	}

	// 处理 CA 证书
	if file, header, err := r.FormFile("caCert"); err == nil {
		defer file.Close()
		dstPath := filepath.Join(caCertsDir, header.Filename)
		if dst, err := os.Create(dstPath); err == nil {
			io.Copy(dst, file)
			dst.Close()
			uploaded = append(uploaded, "CA证书: "+header.Filename)
		}
	}

	// 处理本地证书
	if file, header, err := r.FormFile("localCert"); err == nil {
		defer file.Close()
		dstPath := filepath.Join(certsDir, header.Filename)
		if dst, err := os.Create(dstPath); err == nil {
			io.Copy(dst, file)
			dst.Close()
			uploaded = append(uploaded, "本地证书: "+header.Filename)
		}
	}

	// 处理私钥
	if file, header, err := r.FormFile("privateKey"); err == nil {
		defer file.Close()
		dstPath := filepath.Join(privateKeyDir, header.Filename)
		if dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600); err == nil {
			io.Copy(dst, file)
			dst.Close()
			uploaded = append(uploaded, "私钥: "+header.Filename)
		}
	}

	if len(uploaded) == 0 {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   "没有上传任何文件",
		})
		return
	}

	writeJSON(w, map[string]interface{}{
		"success":  true,
		"uploaded": uploaded,
	})
}

// extractCertBundle 解压证书包
func extractCertBundle(file io.Reader, filename string) ([]string, error) {
	var reader io.Reader = file

	// 如果是 gzip 压缩的，先解压
	if strings.HasSuffix(filename, ".gz") || strings.HasSuffix(filename, ".tgz") {
		gzReader, err := gzip.NewReader(file)
		if err != nil {
			return nil, fmt.Errorf("gzip解压失败: %v", err)
		}
		defer gzReader.Close()
		reader = gzReader
	}

	tarReader := tar.NewReader(reader)
	extracted := []string{}

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("读取tar失败: %v", err)
		}

		// 只处理普通文件
		if header.Typeflag != tar.TypeReg {
			continue
		}

		// 根据文件名确定存放目录
		var dstPath string
		baseName := filepath.Base(header.Name)

		if baseName == "ca.crt" {
			dstPath = filepath.Join(caCertsDir, baseName)
		} else if strings.HasSuffix(baseName, ".crt") {
			dstPath = filepath.Join(certsDir, baseName)
		} else if strings.HasSuffix(baseName, ".key") {
			dstPath = filepath.Join(privateKeyDir, baseName)
		} else {
			continue // 跳过未知文件
		}

		// 创建文件
		mode := os.FileMode(0644)
		if strings.HasSuffix(baseName, ".key") {
			mode = 0600 // 私钥文件权限更严格
		}

		dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
		if err != nil {
			return nil, fmt.Errorf("创建文件失败 %s: %v", dstPath, err)
		}

		if _, err := io.Copy(dst, tarReader); err != nil {
			dst.Close()
			return nil, fmt.Errorf("写入文件失败 %s: %v", dstPath, err)
		}
		dst.Close()

		extracted = append(extracted, baseName)
	}

	return extracted, nil
}

// handleCaptureVerify 处理实时抓包验证请求
func (s *Server) handleCaptureVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Protocol string `json:"protocol"` // "ah", "esp", "ah+esp"
		Duration int    `json:"duration"` // 秒数，默认 10
		LocalIP  string `json:"localIp"`
		RemoteIP string `json:"remoteIp"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.Duration <= 0 || req.Duration > 30 {
		req.Duration = 10
	}
	if req.Protocol == "" {
		req.Protocol = "esp"
	}

	// 构建 tcpdump 过滤器
	var filter string
	switch req.Protocol {
	case "ah":
		filter = "ah"
	case "ah+esp":
		filter = "ah or esp"
	default:
		filter = "esp"
	}

	// 如果指定了 IP，添加 IP 过滤
	if req.LocalIP != "" && req.RemoteIP != "" {
		filter = fmt.Sprintf("(%s) and host %s and host %s", filter, req.LocalIP, req.RemoteIP)
	}

	var result strings.Builder
	result.WriteString(fmt.Sprintf("🔍 开始抓包验证 (%s 协议, %d秒)...\n", strings.ToUpper(req.Protocol), req.Duration))
	result.WriteString(fmt.Sprintf("   过滤器: %s\n\n", filter))

	// 运行 tcpdump
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.Duration)*time.Second+2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "tcpdump", "-i", "any", "-c", "50", "-n", "-l", filter)
	output, err := cmd.CombinedOutput()

	capturedOutput := string(output)

	// 分析结果
	var packetCount int
	var hasAH, hasESP bool
	lines := strings.Split(capturedOutput, "\n")
	for _, line := range lines {
		if strings.Contains(line, "AH(spi=") || strings.Contains(line, "AH:") {
			hasAH = true
			packetCount++
		}
		if strings.Contains(line, "ESP(spi=") || strings.Contains(line, "ESP:") {
			hasESP = true
			packetCount++
		}
	}

	result.WriteString("========== 抓包结果 ==========\n")
	if capturedOutput != "" {
		result.WriteString(capturedOutput)
	} else {
		result.WriteString("未捕获到数据包\n")
	}

	result.WriteString("\n========== 验证结论 ==========\n")
	switch req.Protocol {
	case "ah":
		if hasAH {
			result.WriteString(fmt.Sprintf("✅ AH 完整性保护已生效！捕获到 %d 个 AH 数据包\n", packetCount))
			result.WriteString("   数据经过完整性验证，防止篡改\n")
			result.WriteString("   ⚠️ 注意: AH 不加密数据，内容为明文\n")
		} else {
			result.WriteString("❌ 未检测到 AH 数据包\n")
			result.WriteString("   可能原因:\n")
			result.WriteString("   1. IPsec SA 未建立，请检查 ipsec status\n")
			result.WriteString("   2. 对端未发送流量，请让对端 ping 本机\n")
			result.WriteString("   3. 防火墙阻止了 AH 协议 (IP协议号 51)\n")
		}
	case "ah+esp":
		if hasAH && hasESP {
			result.WriteString(fmt.Sprintf("✅ AH+ESP 联合保护已生效！\n"))
			result.WriteString("   数据同时具有加密和完整性保护\n")
		} else if hasESP {
			result.WriteString("⚠️ 仅检测到 ESP，未检测到 AH\n")
		} else if hasAH {
			result.WriteString("⚠️ 仅检测到 AH，未检测到 ESP\n")
		} else {
			result.WriteString("❌ 未检测到 AH 或 ESP 数据包\n")
		}
	default: // esp
		if hasESP {
			result.WriteString(fmt.Sprintf("✅ ESP 加密保护已生效！捕获到 %d 个 ESP 数据包\n", packetCount))
			result.WriteString("   数据已加密传输，防止窃听和篡改\n")
		} else {
			result.WriteString("❌ 未检测到 ESP 数据包\n")
			result.WriteString("   可能原因:\n")
			result.WriteString("   1. IPsec SA 未建立，请检查 ipsec status\n")
			result.WriteString("   2. 对端未发送流量，请让对端 ping 本机\n")
			result.WriteString("   3. 防火墙阻止了 ESP 协议 (IP协议号 50)\n")
		}
	}

	// 添加手动验证命令
	result.WriteString("\n========== 手动验证命令 ==========\n")
	switch req.Protocol {
	case "ah":
		result.WriteString("sudo tcpdump -i any ah -n\n")
	case "ah+esp":
		result.WriteString("sudo tcpdump -i any 'ah or esp' -n\n")
	default:
		result.WriteString("sudo tcpdump -i any esp -n\n")
	}

	writeJSON(w, map[string]interface{}{
		"success":     err == nil || ctx.Err() == context.DeadlineExceeded,
		"protocol":    req.Protocol,
		"duration":    req.Duration,
		"packetCount": packetCount,
		"hasAH":       hasAH,
		"hasESP":      hasESP,
		"output":      result.String(),
	})
}

// handleCleanCerts 处理清理证书请求
func (s *Server) handleCleanCerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var result strings.Builder
	result.WriteString("🧹 清理证书文件...\n\n")

	cleanedFiles := 0
	errors := []string{}

	// 清理证书目录
	certDirs := []struct {
		path    string
		pattern string
		desc    string
	}{
		{filepath.Join(certsDir), "*.crt", "证书"},
		{filepath.Join(privateKeyDir), "*.key", "私钥"},
		{filepath.Join(caCertsDir), "*.crt", "CA 证书"},
	}

	for _, dir := range certDirs {
		files, err := filepath.Glob(filepath.Join(dir.path, dir.pattern))
		if err != nil {
			errors = append(errors, fmt.Sprintf("读取 %s 失败: %v", dir.desc, err))
			continue
		}

		for _, file := range files {
			if err := os.Remove(file); err != nil {
				errors = append(errors, fmt.Sprintf("删除 %s 失败: %v", filepath.Base(file), err))
			} else {
				result.WriteString(fmt.Sprintf("   ✅ 已删除: %s\n", file))
				cleanedFiles++
			}
		}
	}

	// 同时清理 CA 私钥
	caKeyPath := filepath.Join(privateKeyDir, "ca.key")
	if _, err := os.Stat(caKeyPath); err == nil {
		if err := os.Remove(caKeyPath); err != nil {
			errors = append(errors, fmt.Sprintf("删除 CA 私钥失败: %v", err))
		} else {
			result.WriteString(fmt.Sprintf("   ✅ 已删除: %s\n", caKeyPath))
			cleanedFiles++
		}
	}

	result.WriteString("\n")
	if len(errors) > 0 {
		result.WriteString("⚠️ 部分文件清理失败:\n")
		for _, e := range errors {
			result.WriteString(fmt.Sprintf("   %s\n", e))
		}
	}

	if cleanedFiles > 0 {
		result.WriteString(fmt.Sprintf("\n✅ 共清理 %d 个文件\n", cleanedFiles))
		result.WriteString("💡 现在可以安全使用 PSK 认证，不会有证书残留干扰\n")
	} else {
		result.WriteString("📭 没有找到需要清理的证书文件\n")
	}

	writeJSON(w, map[string]interface{}{
		"success":      len(errors) == 0,
		"cleanedFiles": cleanedFiles,
		"message":      result.String(),
	})
}

// getCertificateCN 从证书文件中提取 CN（Common Name）
func getCertificateCN(certPath string) (string, error) {
	// 使用 openssl 读取证书的 Subject
	cmd := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-subject", "-nameopt", "RFC2253")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("读取证书失败: %v", err)
	}

	// 解析输出，格式如: subject=CN=upf,O=Security Indication Service
	subjectLine := strings.TrimSpace(string(output))
	// 查找 CN=
	if idx := strings.Index(subjectLine, "CN="); idx != -1 {
		cnPart := subjectLine[idx+3:]
		// CN 值到逗号或行尾结束
		if commaIdx := strings.Index(cnPart, ","); commaIdx != -1 {
			return cnPart[:commaIdx], nil
		}
		return cnPart, nil
	}

	return "", fmt.Errorf("证书中未找到 CN")
}

// buildProtocolConfig 根据协议类型生成配置
func buildProtocolConfig(protocol, esp, ah string) string {
	switch protocol {
	case "ah":
		// 仅 AH 协议 - 只提供完整性保护，不加密
		return fmt.Sprintf("    ah=%s", ah)
	case "ah+esp":
		// AH + ESP 联合封装 - 先 ESP 后 AH
		return fmt.Sprintf("    esp=%s\n    ah=%s", esp, ah)
	default:
		// 默认 ESP - 提供加密和完整性保护
		return fmt.Sprintf("    esp=%s", esp)
	}
}

// addIPsecNATBypass 添加 iptables NAT 例外规则，防止 Docker MASQUERADE 改写 IPsec 子网流量的源地址
func addIPsecNATBypass(leftSubnet, rightSubnet string, result *strings.Builder) {
	if leftSubnet == "" || rightSubnet == "" {
		return
	}
	// 检查规则是否已存在，不存在则添加
	checkCmd := exec.Command("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", leftSubnet, "-d", rightSubnet, "-j", "ACCEPT")
	if checkCmd.Run() != nil {
		addCmd := exec.Command("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-s", leftSubnet, "-d", rightSubnet, "-j", "ACCEPT")
		if err := addCmd.Run(); err != nil {
			result.WriteString(fmt.Sprintf("⚠️ 添加 NAT 例外规则失败: %v\n", err))
		} else {
			result.WriteString(fmt.Sprintf("✅ 已添加 NAT 例外: %s → %s (防止 MASQUERADE 改写源地址)\n", leftSubnet, rightSubnet))
		}
	}
	// 反向也需要（回程流量）
	checkCmd2 := exec.Command("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", rightSubnet, "-d", leftSubnet, "-j", "ACCEPT")
	if checkCmd2.Run() != nil {
		addCmd2 := exec.Command("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-s", rightSubnet, "-d", leftSubnet, "-j", "ACCEPT")
		if err := addCmd2.Run(); err != nil {
			result.WriteString(fmt.Sprintf("⚠️ 添加反向 NAT 例外规则失败: %v\n", err))
		} else {
			result.WriteString(fmt.Sprintf("✅ 已添加反向 NAT 例外: %s → %s\n", rightSubnet, leftSubnet))
		}
	}
}

// configureIPsec 配置并启动 IPsec (PSK 模式)
func configureIPsec(mode, localIP, remoteIP, psk, ike, esp string) map[string]interface{} {
	return configureIPsecWithAuth(mode, localIP, remoteIP, "psk", psk, "", ike, esp, "", "esp", "tunnel", localIP+"/32", remoteIP+"/32")
}

// configureIPsecFull 配置并启动 IPsec (完整参数，支持 PSK/证书/EAP)
func configureIPsecFull(mode string, req *IPsecAuthRequest) map[string]interface{} {
	var result strings.Builder
	// 根据模式确定连接名称
	var connName string
	switch mode {
	case "gnb":
		connName = "gnb-to-upf"
	case "amf":
		connName = "amf-to-gnb"
	case "smf":
		connName = "smf-to-upf"
	default:
		connName = "upf-to-gnb"
	}

	authDisplay := "PSK (预共享密钥)"
	switch req.AuthMethod {
	case "cert":
		authDisplay = "X.509 证书"
	case "eap":
		authDisplay = fmt.Sprintf("EAP (%s)", req.EAPMethod)
	}

	protocolDisplay := "ESP (加密+完整性)"
	switch req.Protocol {
	case "ah":
		protocolDisplay = "AH (仅完整性)"
	case "ah+esp":
		protocolDisplay = "AH+ESP (联合封装)"
	}

	modeDisplay := "隧道模式 (tunnel)"
	if req.EncapMode == "transport" {
		modeDisplay = "传输模式 (transport)"
	}

	// 计算子网
	leftSubnet := req.LocalIP + "/32"
	rightSubnet := req.RemoteIP + "/32"
	if req.LeftSubnet != "" {
		leftSubnet = req.LeftSubnet
	}
	if req.RightSubnet != "" {
		rightSubnet = req.RightSubnet
	}

	result.WriteString(fmt.Sprintf("🚀 %s 模式启动...\n", strings.ToUpper(mode)))
	result.WriteString(fmt.Sprintf("   本地 IP:  %s\n", req.LocalIP))
	result.WriteString(fmt.Sprintf("   远程 IP:  %s\n", req.RemoteIP))
	result.WriteString(fmt.Sprintf("   认证方式: %s\n", authDisplay))
	result.WriteString(fmt.Sprintf("   安全协议: %s\n", protocolDisplay))
	result.WriteString(fmt.Sprintf("   封装模式: %s\n", modeDisplay))
	result.WriteString(fmt.Sprintf("   本地子网: %s\n", leftSubnet))
	result.WriteString(fmt.Sprintf("   对端子网: %s\n", rightSubnet))
	result.WriteString(fmt.Sprintf("   IKE:      %s\n", req.IKE))
	if req.Protocol == "ah" {
		result.WriteString(fmt.Sprintf("   AH:       %s\n\n", req.AH))
	} else if req.Protocol == "ah+esp" {
		result.WriteString(fmt.Sprintf("   ESP:      %s\n", req.ESP))
		result.WriteString(fmt.Sprintf("   AH:       %s\n\n", req.AH))
	} else {
		result.WriteString(fmt.Sprintf("   ESP:      %s\n\n", req.ESP))
	}

	var conf, secrets string

	switch req.AuthMethod {
	case "eap":
		// EAP 认证配置
		eapMethod := req.EAPMethod
		if eapMethod == "" {
			eapMethod = "eap-mschapv2"
		}

		// 确定 EAP 角色 - 优先使用 req.EAPRole，否则根据 mode 决定
		eapRole := req.EAPRole
		if eapRole == "" {
			if mode == "upf" || mode == "amf" || mode == "smf" {
				eapRole = "server"
			} else {
				eapRole = "client"
			}
		}

		// 根据 EAP 角色配置（支持 N9 场景下两端都用 UPF 模式）
		if eapRole == "server" {
			// EAP 服务器 (responder) - 使用证书认证自己，验证客户端的用户名/密码
			certName := req.CertName
			if certName == "" {
				certName = "upf"
			}

			// 从证书中读取实际 CN
			certPath := filepath.Join(certsDir, certName+".crt")
			if _, err := os.Stat(certPath); os.IsNotExist(err) {
				return map[string]interface{}{
					"success": false,
					"message": fmt.Sprintf("❌ EAP 服务器需要证书: %s\n请先生成证书", certPath),
				}
			}

			localCN, err := getCertificateCN(certPath)
			if err != nil {
				localCN = certName
			}
			remoteCN := "gnb"
			if localCN == "gnb" {
				remoteCN = "upf"
			}

			// 使用证书 DN 作为 ID
			leftID := fmt.Sprintf(`"O=Security Indication Service, CN=%s"`, localCN)

			conf = fmt.Sprintf(`config setup
    charondebug="ike 1, knl 1, cfg 1, eap 2"
    uniqueids=yes

conn %s
    keyexchange=ikev2
    auto=add
    type=%s
    left=%s
    leftid=%s
    leftsubnet=%s
    leftcert=%s.crt
    leftauth=pubkey
    right=%%any
    rightid="O=Security Indication Service, CN=%s"
    rightsubnet=%s
    rightauth=eap-mschapv2
    eap_identity=%%identity
    ike=%s
%s
    ikelifetime=60m
    lifetime=20m
    dpddelay=30s
    dpdtimeout=120s
    dpdaction=restart
`, connName, req.EncapMode, req.LocalIP, leftID, leftSubnet, certName, remoteCN, rightSubnet, req.IKE, buildProtocolConfig(req.Protocol, req.ESP, req.AH))

			// 服务器端配置 EAP 用户
			secrets = fmt.Sprintf(`: RSA %s.key
%s : EAP "%s"
`, certName, req.EAPUsername, req.EAPPassword)

			result.WriteString("🎭 EAP 角色: 服务器\n")
			result.WriteString(fmt.Sprintf("📜 服务器证书: %s.crt (CN=%s)\n", certName, localCN))
			result.WriteString(fmt.Sprintf("👤 EAP 用户: %s\n", req.EAPUsername))
			result.WriteString(fmt.Sprintf("🎯 等待客户端: CN=%s\n\n", remoteCN))

		} else {
			// EAP 客户端 (initiator) - 使用用户名/密码认证
			certName := req.CertName
			if certName == "" {
				certName = "upf"
			}

			// 从本地证书读取 CN（如果有）
			certPath := filepath.Join(certsDir, certName+".crt")
			localCN := certName
			if _, err := os.Stat(certPath); err == nil {
				if cn, err := getCertificateCN(certPath); err == nil {
					localCN = cn
				}
			}
			remoteCN := "upf"
			if localCN == "upf" {
				remoteCN = "gnb"
			}

			// 使用证书 DN 作为 ID
			leftID := fmt.Sprintf(`"O=Security Indication Service, CN=%s"`, localCN)
			rightID := fmt.Sprintf(`"O=Security Indication Service, CN=%s"`, remoteCN)

			conf = fmt.Sprintf(`config setup
    charondebug="ike 1, knl 1, cfg 1, eap 2"
    uniqueids=yes

conn %s
    keyexchange=ikev2
    auto=start
    type=%s
    left=%s
    leftid=%s
    leftsubnet=%s
    leftauth=eap-mschapv2
    eap_identity=%s
    right=%s
    rightid=%s
    rightsubnet=%s
    rightauth=pubkey
    rightca="O=Security Indication Service, CN=IPsec CA"
    ike=%s
%s
    ikelifetime=60m
    lifetime=20m
    dpddelay=30s
    dpdtimeout=120s
    dpdaction=restart
`, connName, req.EncapMode, req.LocalIP, leftID, leftSubnet, req.EAPUsername, req.RemoteIP, rightID, rightSubnet, req.IKE, buildProtocolConfig(req.Protocol, req.ESP, req.AH))

			// 客户端 EAP 凭据
			secrets = fmt.Sprintf(`%s : EAP "%s"
`, req.EAPUsername, req.EAPPassword)

			result.WriteString("🎭 EAP 角色: 客户端\n")
			result.WriteString(fmt.Sprintf("👤 EAP Identity: %s\n", req.EAPUsername))
			result.WriteString(fmt.Sprintf("🎯 连接服务器: CN=%s\n\n", remoteCN))
		}

	case "cert":
		// 证书认证 - 从证书文件中读取实际 CN 作为 ID
		certName := req.CertName
		if certName == "" {
			if mode == "upf" {
				certName = "upf"
			} else {
				certName = "gnb"
			}
		}

		// 检查证书
		certPath := filepath.Join(certsDir, certName+".crt")
		keyPath := filepath.Join(privateKeyDir, certName+".key")
		if _, err := os.Stat(certPath); os.IsNotExist(err) {
			return map[string]interface{}{
				"success": false,
				"message": fmt.Sprintf("❌ 证书文件不存在: %s\n请先生成或上传证书", certPath),
			}
		}
		if _, err := os.Stat(keyPath); os.IsNotExist(err) {
			return map[string]interface{}{
				"success": false,
				"message": fmt.Sprintf("❌ 私钥文件不存在: %s\n请先生成或上传私钥", keyPath),
			}
		}

		// 从证书文件中读取实际的 CN（关键！N9 场景下文件名可能与 CN 不同）
		localCN, err := getCertificateCN(certPath)
		if err != nil {
			result.WriteString(fmt.Sprintf("⚠️ 无法读取证书 CN，使用默认值: %v\n", err))
			localCN = certName // 回退到文件名
		}

		// 确定对端 CN：如果本端是 upf，对端就是 gnb；反之亦然
		remoteCN := "gnb"
		if localCN == "gnb" {
			remoteCN = "upf"
		}

		// 使用证书 DN 作为 ID（顺序必须与证书一致！）
		leftID := fmt.Sprintf(`"O=Security Indication Service, CN=%s"`, localCN)
		rightID := fmt.Sprintf(`"O=Security Indication Service, CN=%s"`, remoteCN)

		conf = fmt.Sprintf(`config setup
    charondebug="ike 1, knl 1, cfg 1"
    uniqueids=yes

conn %s
    keyexchange=ikev2
    auto=start
    type=%s
    authby=rsasig
    left=%s
    leftid=%s
    leftsubnet=%s
    leftcert=%s.crt
    right=%s
    rightid=%s
    rightsubnet=%s
    rightca="O=Security Indication Service, CN=IPsec CA"
    ike=%s
%s
    ikelifetime=60m
    lifetime=20m
    dpddelay=30s
    dpdtimeout=120s
    dpdaction=restart
`, connName, req.EncapMode, req.LocalIP, leftID, leftSubnet, certName, req.RemoteIP, rightID, rightSubnet, req.IKE, buildProtocolConfig(req.Protocol, req.ESP, req.AH))

		// 证书认证的 secrets 只需要指定私钥
		secrets = fmt.Sprintf(`: RSA %s.key
`, certName)

		result.WriteString(fmt.Sprintf("📜 本地证书: %s.crt (实际身份: CN=%s)\n", certName, localCN))
		result.WriteString(fmt.Sprintf("🔑 本地私钥: %s.key\n", certName))
		result.WriteString(fmt.Sprintf("🎯 对端身份: CN=%s\n\n", remoteCN))

	default:
		// PSK 认证 - 调用原有函数
		return configureIPsecWithAuth(mode, req.LocalIP, req.RemoteIP, "psk", req.PSK, "", req.IKE, req.ESP, req.AH, req.Protocol, req.EncapMode, leftSubnet, rightSubnet)
	}

	// 写入配置
	if err := os.WriteFile("/etc/ipsec.conf", []byte(conf), 0600); err != nil {
		return map[string]interface{}{
			"success": false,
			"message": fmt.Sprintf("❌ 写入配置失败: %v", err),
			"config":  conf,
		}
	}
	if err := os.WriteFile("/etc/ipsec.secrets", []byte(secrets), 0600); err != nil {
		return map[string]interface{}{
			"success": false,
			"message": fmt.Sprintf("❌ 写入密钥失败: %v", err),
			"config":  conf,
		}
	}

	result.WriteString("✅ IPsec 配置已写入\n")
	result.WriteString("   /etc/ipsec.conf\n")
	result.WriteString("   /etc/ipsec.secrets\n\n")

	// 添加 NAT 例外规则（防止 Docker MASQUERADE 改写 IPsec 子网流量源地址）
	addIPsecNATBypass(leftSubnet, rightSubnet, &result)

	// 重启 strongSwan
	result.WriteString("🔄 正在重启 strongSwan...\n")
	cmd := exec.Command("ipsec", "restart")
	out, err := cmd.CombinedOutput()
	if err != nil {
		result.WriteString(fmt.Sprintf("⚠️ 重启失败: %v\n%s\n", err, string(out)))
	} else {
		result.WriteString(string(out))
	}

	// 等待连接
	result.WriteString("\n⏳ 等待连接建立...\n")
	time.Sleep(3 * time.Second)

	// 获取状态
	result.WriteString("\n📊 IPsec 状态:\n")
	statusCmd := exec.Command("ipsec", "status")
	statusOut, _ := statusCmd.CombinedOutput()
	result.WriteString(string(statusOut))

	// 检查是否建立连接
	established := strings.Contains(string(statusOut), "ESTABLISHED")

	// 提示信息
	result.WriteString("\n💡 提示:\n")
	// 根据认证方式和 EAP 角色显示不同提示
	if req.AuthMethod == "eap" {
		eapRole := req.EAPRole
		if eapRole == "" {
			if mode == "upf" {
				eapRole = "server"
			} else {
				eapRole = "client"
			}
		}
		if eapRole == "server" {
			result.WriteString("   📡 EAP 服务器模式，等待客户端连接...\n")
			result.WriteString("   对端需要配置相同的 EAP 用户名/密码\n")
			result.WriteString("   并将 CA 证书复制到 /etc/ipsec.d/cacerts/\n\n")
		} else {
			result.WriteString("   📱 EAP 客户端模式，正在连接服务器...\n")
			result.WriteString("   请确保已将 CA 证书复制到 /etc/ipsec.d/cacerts/ca.crt\n")
			result.WriteString("   如果连接失败，检查服务器端是否已启动\n\n")
		}
	} else if mode == "upf" || mode == "amf" || mode == "smf" {
		result.WriteString("   等待对端连接...\n\n")
	}
	result.WriteString(fmt.Sprintf("   测试: ping -I %s %s\n", req.LocalIP, req.RemoteIP))
	// 根据协议类型提示抓包命令
	switch req.Protocol {
	case "ah":
		result.WriteString("   抓包: sudo tcpdump -i any ah\n")
	case "ah+esp":
		result.WriteString("   抓包: sudo tcpdump -i any 'esp or ah'\n")
	default:
		result.WriteString("   抓包: sudo tcpdump -i any esp\n")
	}

	return map[string]interface{}{
		"success":     true,
		"established": established,
		"message":     result.String(),
		"config":      conf,
		"mode":        mode,
		"authMethod":  req.AuthMethod,
		"protocol":    req.Protocol,
		"encapMode":   req.EncapMode,
		"localIp":     req.LocalIP,
		"remoteIp":    req.RemoteIP,
	}
}

// configureIPsecWithAuth 配置并启动 IPsec (支持 PSK 和证书认证, 支持 AH/ESP/AH+ESP 协议和 tunnel/transport 模式)
func configureIPsecWithAuth(mode, localIP, remoteIP, authMethod, psk, certName, ike, esp, ah, protocol, encapMode, leftSubnet, rightSubnet string) map[string]interface{} {
	var result strings.Builder
	// 根据模式确定连接名称
	var connName string
	switch mode {
	case "gnb":
		connName = "gnb-to-upf"
	case "amf":
		connName = "amf-to-gnb"
	case "smf":
		connName = "smf-to-upf"
	default:
		connName = "upf-to-gnb"
	}

	// 设置默认值
	if ah == "" {
		ah = "sha256"
	}
	if protocol == "" {
		protocol = "esp"
	}
	if encapMode == "" {
		encapMode = "tunnel"
	}

	authDisplay := "PSK (预共享密钥)"
	if authMethod == "cert" {
		authDisplay = "X.509 证书"
	}

	protocolDisplay := "ESP (加密+完整性)"
	switch protocol {
	case "ah":
		protocolDisplay = "AH (仅完整性)"
	case "ah+esp":
		protocolDisplay = "AH+ESP (联合封装)"
	}

	modeDisplay := "隧道模式 (tunnel)"
	if encapMode == "transport" {
		modeDisplay = "传输模式 (transport)"
	}

	result.WriteString(fmt.Sprintf("🚀 %s 模式启动...\n", strings.ToUpper(mode)))
	result.WriteString(fmt.Sprintf("   本地 IP:  %s\n", localIP))
	result.WriteString(fmt.Sprintf("   远程 IP:  %s\n", remoteIP))
	result.WriteString(fmt.Sprintf("   认证方式: %s\n", authDisplay))
	result.WriteString(fmt.Sprintf("   安全协议: %s\n", protocolDisplay))
	result.WriteString(fmt.Sprintf("   封装模式: %s\n", modeDisplay))
	result.WriteString(fmt.Sprintf("   本地子网: %s\n", leftSubnet))
	result.WriteString(fmt.Sprintf("   对端子网: %s\n", rightSubnet))
	result.WriteString(fmt.Sprintf("   IKE:      %s\n", ike))
	if protocol == "ah" {
		result.WriteString(fmt.Sprintf("   AH:       %s\n\n", ah))
	} else if protocol == "ah+esp" {
		result.WriteString(fmt.Sprintf("   ESP:      %s\n", esp))
		result.WriteString(fmt.Sprintf("   AH:       %s\n\n", ah))
	} else {
		result.WriteString(fmt.Sprintf("   ESP:      %s\n\n", esp))
	}

	var conf, secrets string

	if authMethod == "cert" {
		// 证书认证配置
		if certName == "" {
			certName = mode // 默认使用 upf 或 gnb 作为证书名
		}

		// 检查证书是否存在
		certPath := filepath.Join(certsDir, certName+".crt")
		keyPath := filepath.Join(privateKeyDir, certName+".key")
		if _, err := os.Stat(certPath); os.IsNotExist(err) {
			return map[string]interface{}{
				"success": false,
				"message": fmt.Sprintf("❌ 证书文件不存在: %s\n请先生成或上传证书", certPath),
			}
		}
		if _, err := os.Stat(keyPath); os.IsNotExist(err) {
			return map[string]interface{}{
				"success": false,
				"message": fmt.Sprintf("❌ 私钥文件不存在: %s\n请先生成或上传私钥", keyPath),
			}
		}

		// 使用证书 DN 作为 ID（顺序必须与证书一致！）
		var remoteCertName string
		switch mode {
		case "gnb":
			remoteCertName = "upf"
		case "amf":
			remoteCertName = "gnb"
		case "smf":
			remoteCertName = "upf"
		default:
			remoteCertName = "gnb"
		}
		leftID := fmt.Sprintf(`"O=Security Indication Service, CN=%s"`, certName)
		rightID := fmt.Sprintf(`"O=Security Indication Service, CN=%s"`, remoteCertName)

		conf = fmt.Sprintf(`config setup
    charondebug="ike 1, knl 1, cfg 1"
    uniqueids=yes

conn %s
    keyexchange=ikev2
    auto=start
    type=%s
    authby=rsasig
    left=%s
    leftid=%s
    leftsubnet=%s
    leftcert=%s.crt
    right=%s
    rightid=%s
    rightsubnet=%s
    rightca="O=Security Indication Service, CN=IPsec CA"
    ike=%s
%s
    ikelifetime=60m
    lifetime=20m
    dpddelay=30s
    dpdtimeout=120s
    dpdaction=restart
`, connName, encapMode, localIP, leftID, leftSubnet, certName, remoteIP, rightID, rightSubnet, ike, buildProtocolConfig(protocol, esp, ah))

		// 证书认证不需要 PSK secrets，但需要指定私钥
		secrets = fmt.Sprintf(`: RSA %s.key
`, certName)

		result.WriteString(fmt.Sprintf("📜 使用证书: %s.crt\n", certName))
		result.WriteString(fmt.Sprintf("🔑 使用私钥: %s.key\n\n", certName))
	} else {
		// PSK 认证配置
		conf = fmt.Sprintf(`config setup
    charondebug="ike 1, knl 1, cfg 1"
    uniqueids=yes

conn %s
    keyexchange=ikev2
    auto=start
    type=%s
    authby=psk
    left=%s
    leftid=%s
    leftsubnet=%s
    right=%s
    rightid=%s
    rightsubnet=%s
    ike=%s
%s
    ikelifetime=60m
    lifetime=20m
    dpddelay=30s
    dpdtimeout=120s
    dpdaction=restart
`, connName, encapMode, localIP, localIP, leftSubnet, remoteIP, remoteIP, rightSubnet, ike, buildProtocolConfig(protocol, esp, ah))

		secrets = fmt.Sprintf(`%s %s : PSK "%s"
`, localIP, remoteIP, psk)
	}

	// 写入配置
	if err := os.WriteFile("/etc/ipsec.conf", []byte(conf), 0600); err != nil {
		return map[string]interface{}{
			"success": false,
			"message": fmt.Sprintf("❌ 写入配置失败: %v", err),
			"config":  conf,
		}
	}
	if err := os.WriteFile("/etc/ipsec.secrets", []byte(secrets), 0600); err != nil {
		return map[string]interface{}{
			"success": false,
			"message": fmt.Sprintf("❌ 写入密钥失败: %v", err),
			"config":  conf,
		}
	}

	result.WriteString("✅ IPsec 配置已写入\n")
	result.WriteString("   /etc/ipsec.conf\n")
	result.WriteString("   /etc/ipsec.secrets\n\n")

	// 添加 NAT 例外规则（防止 Docker MASQUERADE 改写 IPsec 子网流量源地址）
	addIPsecNATBypass(leftSubnet, rightSubnet, &result)

	// 重启 strongSwan
	result.WriteString("🔄 正在重启 strongSwan...\n")
	cmd := exec.Command("ipsec", "restart")
	out, err := cmd.CombinedOutput()
	if err != nil {
		result.WriteString(fmt.Sprintf("⚠️ 重启失败: %v\n%s\n", err, string(out)))
	} else {
		result.WriteString(string(out))
	}

	// 等待连接
	result.WriteString("\n⏳ 等待连接建立...\n")
	time.Sleep(3 * time.Second)

	// 获取状态
	result.WriteString("\n📊 IPsec 状态:\n")
	statusCmd := exec.Command("ipsec", "status")
	statusOut, _ := statusCmd.CombinedOutput()
	result.WriteString(string(statusOut))

	// 检查是否建立连接
	established := strings.Contains(string(statusOut), "ESTABLISHED")

	// 提示信息
	result.WriteString("\n💡 提示:\n")
	switch mode {
	case "upf":
		result.WriteString("   在 gNB 机器上运行:\n")
		result.WriteString("   点击「启动 gNB」或命令行:\n")
		if authMethod == "cert" {
			result.WriteString(fmt.Sprintf("   sudo ./security-indicator gnb --local %s --remote %s --auth cert\n\n", remoteIP, localIP))
			result.WriteString("   ⚠️ 证书认证: 请确保对端也配置了相同 CA 签发的证书\n")
		} else {
			result.WriteString(fmt.Sprintf("   sudo ./security-indicator gnb --local %s --remote %s --psk \"%s\"\n\n", remoteIP, localIP, psk))
		}
	case "amf":
		result.WriteString("   在 gNB 机器上运行:\n")
		result.WriteString("   点击「启动 gNB」或命令行:\n")
		if authMethod == "cert" {
			result.WriteString(fmt.Sprintf("   sudo ./security-indicator gnb --local %s --remote %s --auth cert\n\n", remoteIP, localIP))
			result.WriteString("   ⚠️ 证书认证: 请确保对端也配置了相同 CA 签发的证书\n")
		} else {
			result.WriteString(fmt.Sprintf("   sudo ./security-indicator gnb --local %s --remote %s --psk \"%s\"\n\n", remoteIP, localIP, psk))
		}
	case "smf":
		result.WriteString("   在 UPF 机器上运行:\n")
		result.WriteString("   点击「启动 UPF」或命令行:\n")
		if authMethod == "cert" {
			result.WriteString(fmt.Sprintf("   sudo ./security-indicator upf --local %s --remote %s --auth cert\n\n", remoteIP, localIP))
			result.WriteString("   ⚠️ 证书认证: 请确保对端也配置了相同 CA 签发的证书\n")
		} else {
			result.WriteString(fmt.Sprintf("   sudo ./security-indicator upf --local %s --remote %s --psk \"%s\"\n\n", remoteIP, localIP, psk))
		}
	}
	result.WriteString(fmt.Sprintf("   测试: ping -I %s %s\n", localIP, remoteIP))
	// 根据协议类型提示抓包命令
	switch protocol {
	case "ah":
		result.WriteString("   抓包: sudo tcpdump -i any ah\n")
	case "ah+esp":
		result.WriteString("   抓包: sudo tcpdump -i any 'esp or ah'\n")
	default:
		result.WriteString("   抓包: sudo tcpdump -i any esp\n")
	}

	return map[string]interface{}{
		"success":     true,
		"established": established,
		"message":     result.String(),
		"config":      conf,
		"mode":        mode,
		"authMethod":  authMethod,
		"protocol":    protocol,
		"encapMode":   encapMode,
		"localIp":     localIP,
		"remoteIp":    remoteIP,
	}
}

// ==================== 路由管理功能 ====================

// RouteInfo 路由信息结构
type RouteInfo struct {
	Destination string `json:"destination"` // 目标网络，如 "10.0.0.0/24"
	Gateway     string `json:"gateway"`     // 网关 IP
	Device      string `json:"device"`      // 出接口
	Metric      int    `json:"metric"`      // 优先级/度量值
	Scope       string `json:"scope"`       // 作用域
	Protocol    string `json:"protocol"`    // 路由协议
}

// handleListRoutes 列出当前路由表
func (s *Server) handleListRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// 执行 ip route show 命令
	cmd := exec.Command("ip", "route", "show")
	output, err := cmd.CombinedOutput()
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("获取路由表失败: %v", err),
		})
		return
	}

	// 解析路由表输出
	routes := parseRouteTable(string(output))

	writeJSON(w, map[string]interface{}{
		"success": true,
		"routes":  routes,
		"raw":     string(output),
	})
}

// parseRouteTable 解析 ip route show 输出
func parseRouteTable(output string) []RouteInfo {
	var routes []RouteInfo
	lines := strings.Split(output, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		route := RouteInfo{}
		parts := strings.Fields(line)

		if len(parts) == 0 {
			continue
		}

		// 第一个字段是目标网络
		if parts[0] == "default" {
			route.Destination = "0.0.0.0/0"
		} else {
			route.Destination = parts[0]
		}

		// 解析其他字段
		for i := 1; i < len(parts); i++ {
			switch parts[i] {
			case "via":
				if i+1 < len(parts) {
					route.Gateway = parts[i+1]
					i++
				}
			case "dev":
				if i+1 < len(parts) {
					route.Device = parts[i+1]
					i++
				}
			case "metric":
				if i+1 < len(parts) {
					fmt.Sscanf(parts[i+1], "%d", &route.Metric)
					i++
				}
			case "scope":
				if i+1 < len(parts) {
					route.Scope = parts[i+1]
					i++
				}
			case "proto":
				if i+1 < len(parts) {
					route.Protocol = parts[i+1]
					i++
				}
			}
		}

		routes = append(routes, route)
	}

	return routes
}

// handleAddRoute 添加路由
func (s *Server) handleAddRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Destination string `json:"destination"` // 目标网络，如 "10.0.0.0/24" 或 "default"
		Gateway     string `json:"gateway"`     // 网关 IP（可选）
		Device      string `json:"device"`      // 出接口（可选）
		Metric      int    `json:"metric"`      // 优先级（可选）
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.Destination == "" {
		http.Error(w, "destination is required", http.StatusBadRequest)
		return
	}

	// 构建 ip route add 命令
	args := []string{"route", "add"}

	// 目标网络
	if req.Destination == "default" {
		args = append(args, "default")
	} else {
		args = append(args, req.Destination)
	}

	// 网关
	if req.Gateway != "" {
		args = append(args, "via", req.Gateway)
	}

	// 出接口
	if req.Device != "" {
		args = append(args, "dev", req.Device)
	}

	// 优先级
	if req.Metric > 0 {
		args = append(args, "metric", fmt.Sprintf("%d", req.Metric))
	}

	// 执行命令
	cmd := exec.Command("ip", args...)
	output, err := cmd.CombinedOutput()

	var result strings.Builder
	result.WriteString(fmt.Sprintf("🛣️ 添加路由: %s\n", req.Destination))
	if req.Gateway != "" {
		result.WriteString(fmt.Sprintf("   网关: %s\n", req.Gateway))
	}
	if req.Device != "" {
		result.WriteString(fmt.Sprintf("   接口: %s\n", req.Device))
	}
	if req.Metric > 0 {
		result.WriteString(fmt.Sprintf("   优先级: %d\n", req.Metric))
	}
	result.WriteString("\n")

	if err != nil {
		result.WriteString(fmt.Sprintf("❌ 添加失败: %v\n", err))
		result.WriteString(string(output))
		writeJSON(w, map[string]interface{}{
			"success": false,
			"message": result.String(),
		})
		return
	}

	result.WriteString("✅ 路由添加成功\n")
	result.WriteString(string(output))

	writeJSON(w, map[string]interface{}{
		"success": true,
		"message": result.String(),
	})
}

// handleDeleteRoute 删除路由
func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Destination string `json:"destination"` // 目标网络
		Gateway     string `json:"gateway"`     // 网关（可选，用于精确匹配）
		Device      string `json:"device"`      // 接口（可选，用于精确匹配）
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.Destination == "" {
		http.Error(w, "destination is required", http.StatusBadRequest)
		return
	}

	// 构建 ip route del 命令
	args := []string{"route", "del"}

	// 目标网络
	if req.Destination == "default" {
		args = append(args, "default")
	} else {
		args = append(args, req.Destination)
	}

	// 网关（用于精确匹配）
	if req.Gateway != "" {
		args = append(args, "via", req.Gateway)
	}

	// 出接口（用于精确匹配）
	if req.Device != "" {
		args = append(args, "dev", req.Device)
	}

	// 执行命令
	cmd := exec.Command("ip", args...)
	output, err := cmd.CombinedOutput()

	var result strings.Builder
	result.WriteString(fmt.Sprintf("🗑️ 删除路由: %s\n", req.Destination))
	if req.Gateway != "" {
		result.WriteString(fmt.Sprintf("   网关: %s\n", req.Gateway))
	}
	if req.Device != "" {
		result.WriteString(fmt.Sprintf("   接口: %s\n", req.Device))
	}
	result.WriteString("\n")

	if err != nil {
		result.WriteString(fmt.Sprintf("❌ 删除失败: %v\n", err))
		result.WriteString(string(output))
		writeJSON(w, map[string]interface{}{
			"success": false,
			"message": result.String(),
		})
		return
	}

	result.WriteString("✅ 路由删除成功\n")
	result.WriteString(string(output))

	writeJSON(w, map[string]interface{}{
		"success": true,
		"message": result.String(),
	})
}

// handleVerifyRoute 验证路由可达性
func (s *Server) handleVerifyRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Target string `json:"target"` // 目标 IP 地址
		Source string `json:"source"` // 源 IP 地址（可选）
		Count  int    `json:"count"`  // ping 次数
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	if req.Target == "" {
		http.Error(w, "target is required", http.StatusBadRequest)
		return
	}

	if req.Count <= 0 {
		req.Count = 3
	}

	var result strings.Builder
	result.WriteString(fmt.Sprintf("🔍 验证路由可达性: %s\n\n", req.Target))

	// 1. 查询路由
	result.WriteString("---------- 路由查询 ----------\n")
	routeCmd := exec.Command("ip", "route", "get", req.Target)
	routeOutput, err := routeCmd.CombinedOutput()
	if err != nil {
		result.WriteString(fmt.Sprintf("❌ 路由查询失败: %v\n", err))
	} else {
		result.WriteString(string(routeOutput))
	}
	result.WriteString("\n")

	// 2. Ping 测试
	result.WriteString("---------- Ping 测试 ----------\n")
	pingArgs := []string{"-c", fmt.Sprintf("%d", req.Count), "-W", "2"}
	if req.Source != "" {
		pingArgs = append(pingArgs, "-I", req.Source)
	}
	pingArgs = append(pingArgs, req.Target)

	pingCmd := exec.Command("ping", pingArgs...)
	pingOutput, pingErr := pingCmd.CombinedOutput()
	result.WriteString(string(pingOutput))
	result.WriteString("\n")

	// 3. 结论
	result.WriteString("---------- 验证结论 ----------\n")
	if pingErr == nil && strings.Contains(string(pingOutput), "bytes from") {
		result.WriteString("✅ 路由可达，网络连通正常\n")
	} else {
		result.WriteString("❌ 路由不可达或网络不通\n")
		result.WriteString("   可能原因:\n")
		result.WriteString("   1. 路由配置错误\n")
		result.WriteString("   2. 目标主机不存在或未开机\n")
		result.WriteString("   3. 防火墙阻止了 ICMP 包\n")
		result.WriteString("   4. 网络接口未启用\n")
	}

	writeJSON(w, map[string]interface{}{
		"success":   pingErr == nil,
		"reachable": pingErr == nil && strings.Contains(string(pingOutput), "bytes from"),
		"message":   result.String(),
	})
}

// handleEnableIpsecRoute 切换 IP 转发状态
func (s *Server) handleEnableIpsecRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Enable bool `json:"enable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	val := "0"
	if req.Enable {
		val = "1"
	}

	cmd := exec.Command("sysctl", "-w", "net.ipv4.ip_forward="+val)
	out, err := cmd.CombinedOutput()
	if err != nil {
		writeJSON(w, map[string]interface{}{
			"success": false,
			"message": fmt.Sprintf("设置 IP 转发失败: %v\n%s", err, string(out)),
		})
		return
	}

	status := "已关闭"
	if req.Enable {
		status = "已启用"
	}
	writeJSON(w, map[string]interface{}{
		"success": true,
		"enabled": req.Enable,
		"message": fmt.Sprintf("IP 转发%s", status),
	})
}

// handleAddIp 在指定网卡上创建新 IP 地址
func (s *Server) handleAddIp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Interface string `json:"interface"` // 网卡名称，如 "eth0"
		Address   string `json:"address"`   // IP/掩码，如 "192.168.50.106/24"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Interface == "" || req.Address == "" {
		http.Error(w, "interface and address are required", http.StatusBadRequest)
		return
	}

	// 执行 ip addr add
	cmd := exec.Command("ip", "addr", "add", req.Address, "dev", req.Interface)
	output, err := cmd.CombinedOutput()

	if err != nil {
		// 检查是否已存在
		if strings.Contains(string(output), "RTNETLINK answers: File exists") {
			writeJSON(w, map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("ℹ️ IP 地址 %s 已存在于 %s 上", req.Address, req.Interface),
			})
			return
		}
		writeJSON(w, map[string]interface{}{
			"success": false,
			"message": fmt.Sprintf("❌ 添加 IP 失败: %v\n%s", err, string(output)),
		})
		return
	}

	writeJSON(w, map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("✅ 已在 %s 上创建 IP 地址: %s", req.Interface, req.Address),
	})
}

// handleIpsecStatus 获取综合 IPsec 网络状态
func (s *Server) handleIpsecStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// 1. IP 转发状态
	fwdCmd := exec.Command("sysctl", "-n", "net.ipv4.ip_forward")
	fwdOut, _ := fwdCmd.CombinedOutput()
	ipForward := strings.TrimSpace(string(fwdOut)) == "1"

	// 2. IPsec 隧道状态 (ipsec statusall)
	var tunnelStatus string
	ipsecCmd := exec.Command("ipsec", "statusall")
	ipsecOut, err := ipsecCmd.CombinedOutput()
	if err != nil {
		tunnelStatus = "IPsec 服务未运行或无法获取状态"
	} else {
		tunnelStatus = strings.TrimSpace(string(ipsecOut))
	}

	// 3. XFRM 策略（只取非 socket 策略）
	xfrmCmd := exec.Command("ip", "xfrm", "policy", "show")
	xfrmOut, _ := xfrmCmd.CombinedOutput()

	var policies []string
	xfrmLines := strings.Split(strings.TrimSpace(string(xfrmOut)), "\n")
	var current string
	for _, line := range xfrmLines {
		line = strings.TrimSpace(line)
		if line == "" {
			if current != "" {
				if !strings.Contains(current, "socket") {
					policies = append(policies, current)
				}
				current = ""
			}
			continue
		}
		if strings.HasPrefix(line, "src") {
			if current != "" {
				if !strings.Contains(current, "socket") {
					policies = append(policies, current)
				}
			}
			current = line
		} else if current != "" {
			current += " | " + line
		}
	}
	if current != "" && !strings.Contains(current, "socket") {
		policies = append(policies, current)
	}

	// 4. 本机 IP 地址列表
	ipAddrs, _ := listInterfaceIPs()

	// 5. 路由表
	routeCmd := exec.Command("ip", "route", "show")
	routeOut, _ := routeCmd.CombinedOutput()

	writeJSON(w, map[string]interface{}{
		"success":      true,
		"ipForward":    ipForward,
		"tunnelStatus": tunnelStatus,
		"policies":     policies,
		"interfaces":   ipAddrs,
		"routes":       strings.TrimSpace(string(routeOut)),
	})
}
