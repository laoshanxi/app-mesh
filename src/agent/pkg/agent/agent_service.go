package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/cloud"
	"github.com/laoshanxi/app-mesh/src/agent/pkg/config"
	"github.com/laoshanxi/app-mesh/src/agent/pkg/grafana"
	"github.com/laoshanxi/app-mesh/src/agent/pkg/utils"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

const (
	RestPathUpload          = "/appmesh/files"
	RestPathDownload        = "/appmesh/files"
	HTTPUserAgentHeaderName = "User-Agent"
	UserAgentAppmeshSDK     = "appmesh/sdk"
	UserAgentAppmeshTCP     = "appmesh/sdk/tcp"

	HTTPHeaderKeyXTargetHost      = "X-Target-Host"
	HTTPHeaderKeyAuthorization    = "Authorization"
	HTTPHeaderKeyAppmeshForwarded = "X-AppMesh-Forwarded"
	HTTPHeaderKeyAppmeshRoute     = "X-AppMesh-Forward-Route"
	HTTPHeaderKeyAppmeshProcess   = "X-AppMesh-Process-Key"
	HTTPHeaderKeyAgentPrecheck   = "X-Appmesh-Agent-Precheck"
	HTTPHeaderKeyXSendFileSocket = "X-Send-File-Socket"
	HTTPHeaderKeyXRecvFileSocket = "X-Recv-File-Socket"
	HTTPHeaderKeyXFileUploadAck  = "X-File-Upload-Ack"
	HTTPHeaderKeyFilePath        = "X-File-Path"

	PermissionHostForward = "host-forward"

	delegateControlHeaderTimeout = 30 * time.Second

	TCPChunkBlockSize = appmesh.TCPChunkBlockSize
)

func isSubscriptionRequest(r *http.Request) bool {
	return r.URL.Path == "/appmesh/apps/subscribe" || strings.HasSuffix(r.URL.Path, "/subscribe") ||
		r.URL.Query().Get("subscribe_events") != ""
}

func stripInternalClientProof(r *http.Request) {
	r.Header.Del(HTTPHeaderKeyAppmeshProcess)
	r.Header.Del(cloud.HeaderHMAC)
	r.Header.Del(HTTPHeaderKeyAppmeshRoute)
	query := r.URL.Query()
	if _, supplied := query["process_key"]; supplied {
		query.Del("process_key")
		r.URL.RawQuery = query.Encode()
	}
}

func localProcessProof(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return ""
	}
	return strings.TrimSpace(r.Header.Get(HTTPHeaderKeyAppmeshProcess))
}

func newForwardPrecheckRequest(authorization string) *Request {
	request := &Request{appmesh.NewRequest()}
	request.HTTPMethod = http.MethodGet
	request.RequestURI = "/appmesh/principals/self"
	request.ClientAddress = "agent-forward-check"
	request.Headers[HTTPUserAgentHeaderName] = UserAgentAppmeshSDK
	request.Headers[HTTPHeaderKeyAuthorization] = authorization
	request.Headers[HTTPHeaderKeyAgentPrecheck] = "1"
	return request
}

func validateForwardBearer(ctx context.Context, localConn *Connection, authorization string) (*Response, error) {
	return localConn.sendRequestDataWithContext(ctx, newForwardPrecheckRequest(authorization))
}

func writeForwardValidationResponse(w http.ResponseWriter, response *Response) {
	for key, value := range response.Headers {
		w.Header().Set(key, value)
	}
	if response.BodyMsgType != "" {
		w.Header().Set("Content-Type", response.BodyMsgType)
	}
	w.WriteHeader(response.HTTPStatus)
	if len(response.Body) > 0 {
		if _, err := w.Write(response.Body); err != nil {
			logger.Warnf("Failed to write forwarding authentication response: %v", err)
		}
	}
}

func forwardPermissionGranted(validation *Response) bool {
	var self struct {
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(validation.Body, &self); err != nil {
		return false
	}
	for _, permission := range self.Permissions {
		if permission == PermissionHostForward {
			return true
		}
	}
	return false
}

var (
	logger       = utils.GetLogger()
	localTCPAddr net.Addr
	localWSSAddr string

	delegateClient     *http.Client
	delegateLongClient *http.Client
	delegateClientOnce sync.Once
	delegateClientErr  error

	uploadAckTimeout        = 30 * time.Second
	errBlockedForwardTarget = errors.New("forwarding to loopback, link-local, or unspecified addresses is not allowed")
	errInsecureForwardHost  = errors.New("HTTPS is required for X-Target-Host when SSL is enabled")
)

func getLocalConnection() (*Connection, error) {
	if localTCPAddr == nil {
		return nil, fmt.Errorf("local daemon address not initialized")
	}
	conn, err := getOrCreateConnection(localTCPAddr, config.ConfigData.REST.SSL.VerifyServer, false)
	if err == nil {
		reclaimWSSFallback(localWSSAddr)
		return conn, nil
	}
	warnTCPDialFallback(err)
	return getOrCreateWSSConnection(localWSSAddr, config.ConfigData.REST.SSL.VerifyServer)
}

func idempotentHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func retryLocalRequest(ctx context.Context, method string, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	return isRequestNotSent(err) || idempotentHTTPMethod(method)
}

func parseForwardTargetURL(forwardingHost string, sslEnabled bool) (*url.URL, error) {
	forwardingURL, err := appmesh.ParseURL(forwardingHost)
	if err != nil || (forwardingURL.Scheme != "http" && forwardingURL.Scheme != "https") ||
		forwardingURL.Hostname() == "" || forwardingURL.User != nil ||
		(forwardingURL.Path != "" && forwardingURL.Path != "/") || forwardingURL.RawQuery != "" ||
		forwardingURL.Fragment != "" {
		if err == nil {
			err = errors.New("invalid target host")
		}
		return nil, err
	}
	if sslEnabled {
		if forwardingURL.Scheme != "https" {
			return nil, errInsecureForwardHost
		}
	} else if !strings.Contains(strings.TrimSpace(forwardingHost), "://") {
		forwardingURL.Scheme = "http"
	}
	return forwardingURL, nil
}

func checkForwardAddr(addr netip.Addr) error {
	if !addr.IsValid() {
		return errBlockedForwardTarget
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		return errBlockedForwardTarget
	}
	return nil
}

func checkForwardHost(host string) error {
	if addr, err := netip.ParseAddr(host); err == nil {
		return checkForwardAddr(addr)
	}
	if addr, ok := parseIPv4Literal(host); ok {
		return checkForwardAddr(addr)
	}
	return nil
}

func parseIPv4Literal(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		if value, ok := parseIPNumber(part); ok {
			values[i] = value
		} else {
			return netip.Addr{}, false
		}
	}
	var value uint64
	switch len(parts) {
	case 1:
		if values[0] > 0xFFFFFFFF {
			return netip.Addr{}, false
		}
		value = values[0]
	case 2:
		if values[0] > 0xFF || values[1] > 0xFFFFFF {
			return netip.Addr{}, false
		}
		value = values[0]<<24 | values[1]
	case 3:
		if values[0] > 0xFF || values[1] > 0xFF || values[2] > 0xFFFF {
			return netip.Addr{}, false
		}
		value = values[0]<<24 | values[1]<<16 | values[2]
	default:
		if values[0] > 0xFF || values[1] > 0xFF || values[2] > 0xFF || values[3] > 0xFF {
			return netip.Addr{}, false
		}
		value = values[0]<<24 | values[1]<<16 | values[2]<<8 | values[3]
	}
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], uint32(value))
	addr, ok := netip.AddrFromSlice(raw[:])
	return addr, ok
}

func parseIPNumber(part string) (uint64, bool) {
	base, digits := 10, "0123456789"
	if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") {
		base, digits = 16, "0123456789abcdefABCDEF"
		part = part[2:]
	} else if len(part) > 1 && part[0] == '0' {
		base, digits = 8, "01234567"
		part = part[1:]
	}
	if part == "" {
		return 0, false
	}
	var value uint64
	for i := 0; i < len(part); i++ {
		digit := strings.IndexByte(digits, part[i])
		if digit < 0 {
			return 0, false
		}
		value = value*uint64(base) + uint64(digit)
		if value > 0xFFFFFFFF {
			return 0, false
		}
	}
	return value, true
}

func checkForwardIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return errBlockedForwardTarget
	}
	return checkForwardAddr(addr)
}

func forwardDialControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	return checkForwardAddr(ap.Addr())
}

func newAgentTransport(tlsCfg *tls.Config) *http.Transport {
	return &http.Transport{
		TLSClientConfig:       tlsCfg,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
}

func newForwardTransport(tlsCfg *tls.Config, responseHeaderTimeout time.Duration) *http.Transport {
	tr := newAgentTransport(tlsCfg)
	tr.DialContext = (&net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   forwardDialControl,
	}).DialContext
	tr.ResponseHeaderTimeout = responseHeaderTimeout
	return tr
}

func getDelegateClient(longRunning bool) (*http.Client, error) {
	delegateClientOnce.Do(func() {
		tlsCfg, err := daemonTLSConfig()
		if err != nil {
			delegateClientErr = err
			return
		}
		delegateClient = &http.Client{
			Transport: newForwardTransport(tlsCfg, delegateControlHeaderTimeout),
		}
		delegateLongClient = &http.Client{
			Transport: newForwardTransport(tlsCfg.Clone(), 0),
		}
	})
	if delegateClientErr != nil {
		return nil, delegateClientErr
	}
	if longRunning {
		return delegateLongClient, nil
	}
	return delegateClient, nil
}

func daemonTLSConfig() (*tls.Config, error) {
	ssl := &config.ConfigData.REST.SSL
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: !ssl.VerifyServer,
	}
	if !ssl.Enabled() {
		return tlsCfg, nil
	}
	verifyServer := ssl.VerifyServer
	clientCert, clientCertKey, caPath := resolveTLSMaterial(verifyServer)
	if verifyServer && caPath != "" {
		ca, err := appmesh.LoadCA(caPath)
		if err != nil {
			return nil, fmt.Errorf("load CA %q: %w", caPath, err)
		}
		tlsCfg.RootCAs = ca
	}
	if clientCert != "" && clientCertKey != "" {
		cert, err := appmesh.LoadCertificatePair(clientCert, clientCertKey)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}

// MonitorConnectionResponse continuously reads messages from a connection and forwards responses
// to their corresponding channels. It handles connection cleanup on errors.
// allowError is retained for API compatibility; read errors only drop the dead
// connection from the pool, and the next request reconnects.
func MonitorConnectionResponse(conn *Connection, allowError bool) {
	defer conn.close()
	defer deleteConnection(conn)

	for {
		response, err := readResponseFromConn(conn)
		if err != nil {
			select {
			case <-conn.closed:
				logger.Debugf("Stopped monitoring closed connection %s: %v", conn, err)
			default:
				logger.Errorf("Failed to parse response from host %s: %v", conn, err)
			}
			return
		}

		conn.onResponse(response)
	}
}

func watchConfigReload(ctx context.Context, allowlist *utils.CORSAllowlist) {
	latestMtime := func() time.Time {
		var latest time.Time
		for _, path := range config.ConfigFileCandidates() {
			if info, err := os.Stat(path); err == nil && info.ModTime().After(latest) {
				latest = info.ModTime()
			}
		}
		return latest
	}
	lastMod := latestMtime()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			current := latestMtime()
			if !current.After(lastMod) {
				continue
			}
			lastMod = current
			reloaded, err := config.Reload()
			if err != nil {
				logger.Warnf("Config reload failed: %v", err)
				continue
			}
			if allowlist != nil {
				origins := reloaded.REST.CorsAllowOrigins
				allowlist.Set(origins)
				logger.Infof("CORS allowlist reloaded from config: %d origin(s)", len(origins))
			}
		}
	}
}

// ListenAndServeREST starts the REST API server
func ListenAndServeREST(ctx context.Context) error {
	var listenAddr = config.ConfigData.REST.RESTListenAddress + ":" + strconv.Itoa(config.ConfigData.REST.RESTListenPort)
	var hostPort = config.ConfigData.REST.RESTListenAddress + ":" + strconv.Itoa(config.ConfigData.REST.TCPAPIPort)
	var wssHostPort = config.ConfigData.REST.RESTListenAddress + ":" + strconv.Itoa(config.ConfigData.REST.WebSocketPort)

	hostPort = strings.Replace(hostPort, "0.0.0.0", "127.0.0.1", 1)
	wssHostPort = strings.Replace(wssHostPort, "0.0.0.0", "127.0.0.1", 1)
	connectAddr, err := net.ResolveTCPAddr("tcp", hostPort)
	if err != nil {
		return fmt.Errorf("failed to resolve address %s: %w", hostPort, err)
	}
	localTCPAddr = connectAddr
	localWSSAddr = wssHostPort

	localConn, err := getLocalConnection()
	if err != nil {
		return fmt.Errorf("failed to connect to daemon (TCP <%s>, WSS <%s>): %w", connectAddr, wssHostPort, err)
	}
	logger.Infof("Established REST connection to daemon via <%s>", localConn)

	corsDisabled := config.ConfigData.REST.CORSDisabled
	utils.EnableGlobalCORS(!corsDisabled)
	corsConfig := utils.DefaultCORSConfig
	corsAllowlist := utils.NewCORSAllowlist(config.ConfigData.REST.CorsAllowOrigins)
	corsConfig.LiveOrigins = corsAllowlist
	logger.Infof("CORS enabled: %v, allowlisted origins: %d", !corsDisabled, len(config.ConfigData.REST.CorsAllowOrigins))

	router := http.NewServeMux()

	grafana.RegisterGrafanaRESTHandler(router)

	if err := RegisterContainerRoutes(router); err != nil {
		logger.Infof("Docker container service disabled: %v", err)
	}

	RegisterAuthRelayRoutes(router)

	authProxy, authPath, err := newAuthReverseProxy()
	if err != nil {
		return err
	}
	if authPath != "" {
		RegisterAuthLogoRoutes(router, authPath)
		router.Handle(authPath, authProxy)
		router.Handle(authPath+"/", authProxy)
	} else {
		logger.Infof("The OIDC issuer has no path. The authentication service is reached directly at <%s>.",
			config.OIDCData.Issuer)
	}

	router.HandleFunc("/", HandleAppMeshRequest)

	var liveAllowlist *utils.CORSAllowlist
	var handler http.Handler = router
	if !corsDisabled {
		handler = utils.Cors(corsConfig)(handler)
		liveAllowlist = corsAllowlist
	}
	go watchConfigReload(ctx, liveAllowlist)

	handler = (func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			next.ServeHTTP(w, r)
		})
	})(handler)

	return StartHTTPSServer(ctx, listenAddr, handler)
}

func newAuthReverseProxy() (http.Handler, string, error) {
	if err := config.ValidateAbsoluteHTTPURL(config.OIDCData.Issuer); err != nil {
		return nil, "", fmt.Errorf("invalid OIDC issuer")
	}
	if err := config.ValidateAbsoluteHTTPURL(config.OIDCData.AccessURL); err != nil {
		return nil, "", fmt.Errorf("invalid OIDC access URL")
	}
	issuer, err := url.Parse(config.OIDCData.Issuer)
	if err != nil {
		return nil, "", fmt.Errorf("invalid OIDC issuer")
	}
	target, err := url.Parse(config.OIDCData.AccessURL)
	if err != nil {
		return nil, "", fmt.Errorf("invalid OIDC access URL")
	}
	issuerPath := strings.TrimSuffix(issuer.Path, "/")
	targetPath := strings.TrimSuffix(target.Path, "/")
	proxy := httputil.NewSingleHostReverseProxy(target)
	var authRoots *x509.CertPool
	if config.OIDCData.CAPath != "" {
		authRoots, err = appmesh.LoadCA(config.ResolveAbsolutePath(config.OIDCData.CAPath))
		if err != nil {
			return nil, "", fmt.Errorf("failed to load the authentication-service CA: %w", err)
		}
	}
	authTransport := newAgentTransport(&tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: !config.OIDCData.TLSVerify,
		RootCAs:            authRoots,
	})
	authTransport.ResponseHeaderTimeout = delegateControlHeaderTimeout
	proxy.Transport = authTransport
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, proxyErr error) {
		logger.Warnf("Authentication-service reverse proxy failed: %v", proxyErr)
		utils.HTTPError(w, "Authentication service is unavailable", http.StatusBadGateway)
	}
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		incomingPath := req.URL.Path
		originalDirector(req)
		suffix := strings.TrimPrefix(incomingPath, issuerPath)
		if suffix != "" && !strings.HasPrefix(suffix, "/") {
			suffix = "/" + suffix
		}
		req.URL.Path = targetPath + suffix
		if req.URL.Path == "" {
			req.URL.Path = "/"
		}
		req.URL.RawPath = ""
		req.Host = target.Host
	}
	return proxy, issuerPath, nil
}

// StartHTTPSServer starts the REST server; plaintext when SSL.SSLEnabled=false.
func StartHTTPSServer(ctx context.Context, restAgentAddr string, handler http.Handler) error {
	if !config.ConfigData.REST.SSL.Enabled() {
		logger.Warnf("<App Mesh Agent> SSL is disabled: serving PLAINTEXT on %s (TLS terminates upstream)", restAgentAddr)
		server := &http.Server{
			Addr:              restAgentAddr,
			Handler:           handler,
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    64 << 10,
		}
		return servePlain(ctx, restAgentAddr, server)
	}
	if !config.ConfigData.REST.SSL.VerifyServer {
		logger.Warnf("<App Mesh Agent> REST.SSL.VerifyServer is false: outgoing TLS connections accept any server certificate")
	}
	serverCA, err := appmesh.LoadCertificatePair(config.ConfigData.REST.SSL.SSLCertificateFile,
		config.ConfigData.REST.SSL.SSLCertificateKeyFile)
	if err != nil {
		return fmt.Errorf("failed to load server certificate and key: %w", err)
	}

	clientAuth := tls.NoClientCert
	var clientCA *x509.CertPool
	if config.ConfigData.REST.SSL.VerifyClient {
		clientAuth = tls.RequireAndVerifyClientCert
		clientCA, err = appmesh.LoadCA(config.ConfigData.REST.SSL.SSLCAPath)
		if err != nil {
			return fmt.Errorf("failed to load client CA: %w", err)
		}
	}

	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		Certificates:     []tls.Certificate{serverCA},
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},
		// CipherSuites only applies to TLS 1.2; TLS 1.3 suites are not configurable in Go.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},

		ClientAuth: clientAuth,
		ClientCAs:  clientCA,

		SessionTicketsDisabled: false,

	}

	server := &http.Server{
		Addr:      restAgentAddr,
		Handler:   handler,
		TLSConfig: tlsConfig,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	return serveTLS(ctx, restAgentAddr, server)
}

func serve(ctx context.Context, address string, server *http.Server, wrap func(net.Listener) net.Listener) error {
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", address, err)
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Warnf("Graceful shutdown failed: %v", err)
		}
	}()

	logger.Infof("<App Mesh Agent> Listening on %s", address)
	if wrap != nil {
		ln = wrap(ln)
	}
	return server.Serve(ln)
}

func servePlain(ctx context.Context, address string, server *http.Server) error {
	if err := serve(ctx, address, server, nil); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("plain server error: %w", err)
	}
	return nil
}

func serveTLS(ctx context.Context, address string, server *http.Server) error {
	err := serve(ctx, address, server, func(ln net.Listener) net.Listener {
		return tls.NewListener(ln, server.TLSConfig)
	})
	if err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("server error: %w", err)
	}
	return nil
}

// HandleAppMeshRequest processes AppMesh requests
func HandleAppMeshRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

	// The daemon accepts process proof only from a loopback peer, which this agent
	// is for every caller: keep it only when the caller itself is loopback, and
	// attach it on the local hop alone. The daemon still verifies the key.
	processKey := localProcessProof(r)

	stripInternalClientProof(r)

	localConn, err := getLocalConnection()
	if err != nil {
		logger.Errorf("Failed to connect to local daemon: %v", err)
		utils.HTTPError(w, "failed to connect to local service", http.StatusBadGateway)
		return
	}
	targetConnection := localConn

	forwardingHost := string(r.Header.Get(HTTPHeaderKeyXTargetHost))
	if forwardingHost != "" {
		r.Header.Del(HTTPHeaderKeyXTargetHost)
		authorization := strings.TrimSpace(r.Header.Get(HTTPHeaderKeyAuthorization))
		if authorization == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="appmesh"`)
			utils.HTTPError(w, "Forwarded requests require bearer authentication", http.StatusUnauthorized)
			return
		}
		validation, validationErr := validateForwardBearer(r.Context(), localConn, authorization)
		if validationErr != nil && retryLocalRequest(r.Context(), http.MethodGet, validationErr) {
			refreshLocalConnection(localConn)
			if freshConn, freshErr := getLocalConnection(); freshErr == nil {
				localConn, targetConnection = freshConn, freshConn
				validation, validationErr = validateForwardBearer(r.Context(), localConn, authorization)
			}
		}
		if validationErr != nil {
			logger.Errorf("Failed to validate forwarding authentication: %v", validationErr)
			utils.HTTPError(w, "authentication service is unavailable", http.StatusServiceUnavailable)
			return
		}
		if validation.HTTPStatus < http.StatusOK || validation.HTTPStatus >= http.StatusMultipleChoices {
			writeForwardValidationResponse(w, validation)
			return
		}
		if !forwardPermissionGranted(validation) {
			utils.HTTPJSONError(w, "Permission denied", http.StatusForbidden)
			return
		}
		if isSubscriptionRequest(r) {
			utils.HTTPError(w, "Forwarded subscriptions require TCP or WebSocket", http.StatusMethodNotAllowed)
			return
		}

		logger.Debugf("Forward request to %s", forwardingHost)

		forwardingURL, err := parseForwardTargetURL(forwardingHost, config.ConfigData.REST.SSL.Enabled())
		if err != nil {
			if errors.Is(err, errInsecureForwardHost) {
				logger.Warnf("Rejected non-HTTPS target host %q while SSL is enabled", forwardingHost)
				utils.HTTPJSONError(w, err.Error(), http.StatusBadRequest)
				return
			}
			logger.Errorf("Failed to parse target host %q: %v", forwardingHost, err)
			utils.HTTPJSONError(w, "invalid target host", http.StatusBadRequest)
			return
		}
		if ipErr := checkForwardHost(forwardingURL.Hostname()); ipErr != nil {
			logger.Warnf("Blocked forward target %q: %v", forwardingHost, ipErr)
			utils.HTTPJSONError(w, ipErr.Error(), http.StatusBadRequest)
			return
		}
		r.Header.Set(HTTPHeaderKeyAppmeshForwarded, "1")
		if r.Host != "" {
			r.Header.Set("X-Forwarded-Host", r.Host)
		}

		if forwardingURL.Port() == "" || forwardingURL.Port() == strconv.Itoa(config.ConfigData.REST.RESTListenPort) {
			ForwardAppMeshRequest(w, r, forwardingURL)
			return
		} else {
			forwardingAddr, resolveErr := net.ResolveTCPAddr("tcp", net.JoinHostPort(forwardingURL.Hostname(),
				forwardingURL.Port()))
			if resolveErr != nil {
				logger.Errorf("Failed to resolve target host %q: %v", forwardingHost, resolveErr)
				utils.HTTPJSONError(w, "invalid target host", http.StatusBadRequest)
				return
			}
			if ipErr := checkForwardIP(forwardingAddr.IP); ipErr != nil {
				logger.Warnf("Blocked TCP forward target %q (%s): %v", forwardingHost, forwardingAddr.IP, ipErr)
				utils.HTTPJSONError(w, ipErr.Error(), http.StatusBadRequest)
				return
			}
			targetConnection, err = getOrCreateConnection(forwardingAddr, config.ConfigData.REST.SSL.VerifyServer, true)
			if err != nil {
				logger.Errorf("Failed to connect TCP to target host %s with error: %v", forwardingHost, err)
				utils.HTTPJSONError(w, "failed to connect to target host", http.StatusBadGateway)
				return
			}
		}
	}

	if forwardingHost == "" {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/subscribe") {
			utils.HTTPError(w, "Subscribe requires a persistent connection (TCP or WebSocket)", http.StatusMethodNotAllowed)
			return
		}
		query := r.URL.Query()
		if _, supplied := query["subscribe_events"]; supplied {
			query.Del("subscribe_events")
			r.URL.RawQuery = query.Encode()
		}
		if isStreamRequest(r) {
			relayStreamRequest(w, r)
			return
		}
	}

	request, err := newRequestFromHTTP(r)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errRequestBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		utils.HTTPError(w, err.Error(), status)
		return
	}
	request.Headers[HTTPUserAgentHeaderName] = UserAgentAppmeshSDK
	if targetConnection != localConn {
		request.Headers[HTTPUserAgentHeaderName] = UserAgentAppmeshTCP
		markFileTransferHeaders(request)
	} else if request.RequestURI == RestPathDownload {
		transferConn, dialErr := openLocalFileTransferConnection()
		if dialErr != nil {
			logger.Errorf("Failed to open a file transfer connection to the local daemon: %v", dialErr)
			utils.HTTPError(w, "failed to connect to local service", http.StatusBadGateway)
			return
		}
		defer transferConn.close()
		targetConnection = transferConn
		request.Headers[HTTPUserAgentHeaderName] = UserAgentAppmeshTCP
		markFileTransferHeaders(request)
	}
	if processKey != "" && targetConnection == localConn {
		request.Headers[HTTPHeaderKeyAppmeshProcess] = processKey
	}

	resp, sendErr := targetConnection.sendRequestDataWithContext(r.Context(), request)
	if sendErr != nil && targetConnection == localConn && retryLocalRequest(r.Context(), request.HTTPMethod, sendErr) {
		refreshLocalConnection(localConn)
		if freshConn, freshErr := getLocalConnection(); freshErr == nil {
			localConn, targetConnection = freshConn, freshConn
			request.UUID = appmesh.NewRequest().UUID
			resp, sendErr = freshConn.sendRequestDataWithContext(r.Context(), request)
		}
	}
	if sendErr != nil {
		logger.Errorf("Failed to send request to server with error: %v", sendErr)

		if targetConnection != localConn {
			deleteConnection(targetConnection)
		}

		utils.HTTPError(w, "failed to process request", http.StatusBadGateway)
		return
	}

	if forwardingHost == "" {
		refineDirectoryDownloadResponse(r, resp)
	}

	if err := resp.writeToHTTPResponse(w, r); err != nil {
		return
	}

	if resp.TempUploadFilePath != "" {
		defer os.Remove(resp.TempUploadFilePath)
		ackResp, ackErr := targetConnection.sendFileDataAndWaitAck(r.Context(), request.UUID, resp.TempUploadFilePath, uploadAckTimeout)
		if ackErr != nil {
			logger.Errorf("Failed to store uploaded file: %v", ackErr)
			if targetConnection != localConn {
				deleteConnection(targetConnection)
			}
			utils.HTTPError(w, "failed to store the file: "+ackErr.Error(), http.StatusBadGateway)
			return
		}
		if ackResp.HTTPStatus != http.StatusOK {
			h := w.Header()
			h.Del("Content-Length")
			for k, v := range ackResp.Headers {
				h.Set(k, v)
			}
			contentType := ackResp.BodyMsgType
			if contentType == "" {
				contentType = "application/json"
			}
			h.Set("Content-Type", contentType)
			w.WriteHeader(ackResp.HTTPStatus)
			if len(ackResp.Body) > 0 {
				if _, err := w.Write(ackResp.Body); err != nil {
					logger.Warnf("Failed to write upload ACK response for %s: %v", request.UUID, err)
				}
			}
		}
	}
}

func isStreamRequest(r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/appmesh/apps/") {
		return false
	}
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/output/stream"):
		return true
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/task/stream"):
		return true
	}
	return false
}

func relayStreamRequest(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if !config.ConfigData.REST.SSL.Enabled() {
		scheme = "http"
	}
	target := &url.URL{Scheme: scheme, Host: localWSSAddr, Path: r.URL.Path, RawPath: r.URL.RawPath,
		RawQuery: r.URL.RawQuery}
	client, err := newStreamRelayClient()
	if err != nil {
		logger.Errorf("Failed to prepare the stream relay client: %v", err)
		utils.HTTPJSONError(w, "failed to forward request", http.StatusBadGateway)
		return
	}
	defer client.CloseIdleConnections()
	logger.Debugf("Relaying stream request: %s %s", r.Method, target)
	forwardWithClient(w, r, target, client)
}

func newStreamRelayClient() (*http.Client, error) {
	tlsConfig, err := daemonTLSConfig()
	if err != nil {
		return nil, fmt.Errorf("stream relay TLS: %w", err)
	}
	return &http.Client{Transport: newAgentTransport(tlsConfig)}, nil
}

func isLongRunningForwardRequest(r *http.Request) bool {
	p := r.URL.Path
	if (p == "/appmesh/apps/run" && r.URL.Query().Get("sync") == "1") ||
		p == RestPathUpload || p == RestPathDownload || isStreamRequest(r) {
		return true
	}
	if rest, ok := strings.CutPrefix(p, "/appmesh/apps/"); ok {
		if middle, ok := strings.CutSuffix(rest, "/task"); ok {
			return middle != "" && !strings.Contains(middle, "/")
		}
	}
	return false
}

// ForwardAppMeshRequest forwards the incoming request to another host and copies the response back.
func ForwardAppMeshRequest(w http.ResponseWriter, r *http.Request, forwardingHost *url.URL) {
	client, err := getDelegateClient(isLongRunningForwardRequest(r))
	if err != nil {
		logger.Errorf("Failed to prepare the forward client: %v", err)
		utils.HTTPJSONError(w, "failed to forward request", http.StatusBadGateway)
		return
	}
	forwardWithClient(w, r, forwardingHost, client)
}

// Hop-by-hop headers must not be forwarded by a proxy (RFC 7230 6.1).
var hopByHopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade"}

func removeHopByHopHeaders(header http.Header) {
	for _, connValues := range header.Values("Connection") {
		for _, name := range strings.Split(connValues, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopByHopHeaders {
		header.Del(name)
	}
}

func forwardWithClient(w http.ResponseWriter, r *http.Request, forwardingHost *url.URL, client *http.Client) {
	targetHost := forwardingHost.Host
	if forwardingHost.Port() == "" {
		targetHost = net.JoinHostPort(forwardingHost.Hostname(), strconv.Itoa(config.ConfigData.REST.RESTListenPort))
	}
	targetURL := &url.URL{
		Scheme:   forwardingHost.Scheme,
		Host:     targetHost,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	logger.Debugf("Forwarding request: %s %s", r.Method, targetURL)
	req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
	if err != nil {
		logger.Errorf("Failed to create forward request: %v", err)
		utils.HTTPJSONError(w, "failed to create forward request", http.StatusInternalServerError)
		return
	}
	req.Header = r.Header.Clone()
	removeHopByHopHeaders(req.Header)

	resp, err := client.Do(req)
	if err != nil {
		logger.Errorf("Forward request failed with error: %v", err)
		if errors.Is(err, errBlockedForwardTarget) {
			utils.HTTPJSONError(w, errBlockedForwardTarget.Error(), http.StatusBadRequest)
			return
		}
		utils.HTTPJSONError(w, "failed to forward request", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	dst := w.Header()
	for key, values := range resp.Header {
		dst.Del(key)
		for _, value := range values {
			dst.Add(key, value)
		}
	}

	w.WriteHeader(resp.StatusCode)

	if _, err = io.Copy(flushingResponseWriter{ResponseWriter: w}, resp.Body); err != nil {
		if r.Context().Err() != nil {
			logger.Debugf("Forward response stream canceled for %s: %v", targetURL, err)
			return
		}
		logger.Warnf("Failed to copy forwarded response body from %s: %v", targetURL, err)
		panic(http.ErrAbortHandler)
	}
}

type flushingResponseWriter struct {
	http.ResponseWriter
}

func (f flushingResponseWriter) Write(b []byte) (int, error) {
	n, err := f.ResponseWriter.Write(b)
	if n > 0 {
		if flusher, ok := f.ResponseWriter.(http.Flusher); ok {
			flusher.Flush()
		}
	}
	return n, err
}

func decodeFilePathHeader(value string) string {
	if !strings.Contains(value, "%") {
		return value
	}
	decoded, err := url.PathUnescape(value)
	if err != nil {
		logger.Warnf("Invalid X-File-Path escape in %q, using the raw value: %v", value, err)
		return value
	}
	return decoded
}

// HandleRESTFile processes file upload and download requests
func HandleRESTFile(w http.ResponseWriter, r *http.Request, data *Response) error {
	logger.Debugf("Requesting path: %s", r.URL.Path)

	filePath := decodeFilePathHeader(r.Header.Get(HTTPHeaderKeyFilePath))

	switch {
	case r.Method == http.MethodGet && r.URL.Path == RestPathDownload && data.HTTPStatus == http.StatusOK:
		return HandleDownload(w, r, data, filePath)
	case r.Method == http.MethodPost && r.URL.Path == RestPathUpload && data.HTTPStatus == http.StatusOK:
		return HandleUpload(w, r, data, filePath)
	default:
		return errors.New(string(data.Body))
	}
}

var errInvalidFileName = errors.New("file path is not allowed")

var errNoArmedTransfer = errors.New("the service did not arm a verified file transfer")

// HandleDownload processes file download requests. The bytes can only come
// from the daemon-armed temp file — the agent's uuid-named copy of what the
// daemon streamed from its open-then-verify fd — never from a path this side
// re-opens. The client-supplied path survives only as the display filename.
func HandleDownload(w http.ResponseWriter, r *http.Request, data *Response, requestedPath string) error {
	if data.TempDownloadFilePath == "" {
		return errNoArmedTransfer
	}
	defer os.Remove(data.TempDownloadFilePath)

	_, fileName := filepath.Split(requestedPath)
	if fileName == "" || strings.ContainsAny(fileName, "\x00") {
		return errInvalidFileName
	}
	SetDownloadHeaders(w, fileName)

	logger.Debugf("Serving file: %s", fileName)
	http.ServeFile(w, r, data.TempDownloadFilePath)
	logger.Infof("Download file %s finished", requestedPath)
	return nil
}

func refineDirectoryDownloadResponse(req *http.Request, resp *Response) {
	if resp.HTTPStatus != http.StatusNotFound || req == nil ||
		req.Method != http.MethodGet || req.URL.Path != RestPathDownload {
		return
	}
	filePath := decodeFilePathHeader(req.Header.Get(HTTPHeaderKeyFilePath))
	if filePath == "" {
		return
	}
	info, statErr := os.Stat(filePath)
	if statErr != nil || !info.IsDir() {
		return
	}
	resp.HTTPStatus = http.StatusBadRequest
	resp.BodyMsgType = "application/json"
	resp.Body = []byte(`{"message":"Path is not a regular file"}`)
}

// HandleUpload processes file upload requests. The client body is staged into
// the agent's uuid-named temp file and streamed to the daemon's verified fd;
// the destination path is opened only by the daemon (open-then-verify), never
// on this side.
func HandleUpload(w http.ResponseWriter, r *http.Request, data *Response, requestedPath string) error {
	if data.TempUploadFilePath == "" {
		return errNoArmedTransfer
	}
	logger.Debugf("Uploading file: %s", requestedPath)

	if err := SaveUploadedFile(w, r, data.TempUploadFilePath); err != nil {
		return fmt.Errorf("save file failed with error: %w", err)
	}

	return nil
}

// SetDownloadHeaders sets the headers for file download responses
func SetDownloadHeaders(w http.ResponseWriter, fileName string) {
	w.Header().Set("Content-Disposition", contentDispositionAttachment(fileName))
	w.Header().Set("Content-Description", "File Transfer")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Transfer-Encoding", "binary")
	w.Header().Set("Expires", "0")
	w.Header().Set("Cache-Control", "must-revalidate")
	w.Header().Set("Pragma", "public")
}

func contentDispositionAttachment(fileName string) string {
	sanitized := sanitizeFileNameASCII(fileName)
	disposition := "attachment; filename=\"" + sanitized + "\""
	if sanitized != fileName {
		disposition += "; filename*=UTF-8''" + encodeRFC5987ExtValue(fileName)
	}
	return disposition
}

func sanitizeFileNameASCII(fileName string) string {
	var b strings.Builder
	b.Grow(len(fileName))
	for i := 0; i < len(fileName); i++ {
		if c := fileName[i]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '-' || c == '_' || c == ' ' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func encodeRFC5987ExtValue(value string) string {
	const unreserved = "-._!~"
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if c := value[i]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteString(fmt.Sprintf("%%%02X", c))
		}
	}
	return b.String()
}

const (
	maxUploadFileSize = int64(2) << 30
	uploadCopyBufferSize = 32 * 1024
)

// SaveUploadedFile saves an uploaded file directly to the specified path without creating temp files.
// It supports both multipart/form-data and direct body uploads.
func SaveUploadedFile(w http.ResponseWriter, r *http.Request, filePath string) (err error) {
	if filePath == "" {
		return errors.New("file path cannot be empty")
	}

	dst, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("failed to create destination file: %w", err)
	}
	defer func() {
		if closeErr := dst.Close(); err != nil || closeErr != nil {
			os.Remove(filePath)
		}
	}()

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadFileSize)

	var src io.ReadCloser

	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		var mr *multipart.Reader
		if mr, err = r.MultipartReader(); err != nil {
			return fmt.Errorf("failed to create multipart reader: %w", err)
		}

		var part *multipart.Part
		for {
			if part, err = mr.NextPart(); err == io.EOF {
				return errors.New("file part not found in multipart form")
			} else if err != nil {
				return fmt.Errorf("failed to read multipart form: %w", err)
			}

			if part.FormName() == "file" {
				src = part
				break
			}
			part.Close()
		}
	} else {
		src = r.Body
	}
	defer src.Close()

	buf := make([]byte, uploadCopyBufferSize)
	if _, err = io.CopyBuffer(dst, src, buf); err != nil {
		return fmt.Errorf("failed to copy file data: %w", err)
	}

	return nil
}
