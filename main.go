package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

type PreloginResponse struct {
	XMLName        xml.Name `xml:"prelogin-response"`
	Status         string   `xml:"status"`
	Msg            string   `xml:"msg"`
	SamlAuthMethod string   `xml:"saml-auth-method"`
	SamlRequest    string   `xml:"saml-request"`
}

var commentRegex = regexp.MustCompile(`<!--([\s\S]*?)-->`)
var tagRegex = regexp.MustCompile(`<(saml-[a-zA-Z0-9_-]+|prelogin-cookie|portal-[a-zA-Z0-9_-]+)>([\s\S]*?)</(saml-[a-zA-Z0-9_-]+|prelogin-cookie|portal-[a-zA-Z0-9_-]+)>`)

func findHTMLComments(body string) []string {
	matches := commentRegex.FindAllStringSubmatch(body, -1)
	var comments []string
	for _, match := range matches {
		comments = append(comments, match[1])
	}
	return comments
}

func parseSAMLTagsFromComment(comment string) map[string]string {
	tags := make(map[string]string)
	matches := tagRegex.FindAllStringSubmatch(comment, -1)
	for _, match := range matches {
		if match[1] == match[3] {
			tags[match[1]] = strings.TrimSpace(match[2])
		}
	}
	return tags
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '/' || r == '.' || r == '=' || r == ':') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func expandHome(path string) string {
	if strings.HasPrefix(path, "~") {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, path[1:])
		}
	}
	return path
}

func openBrowser(urlStr string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", urlStr)
	case "darwin":
		cmd = exec.Command("open", urlStr)
	default:
		cmd = exec.Command("xdg-open", urlStr)
	}
	return cmd.Start()
}

func findBrowser() (string, error) {
	var pathNames []string
	switch runtime.GOOS {
	case "windows":
		pathNames = []string{"chrome.exe", "msedge.exe", "brave.exe", "chromium.exe"}
	case "darwin":
		pathNames = []string{"google-chrome", "microsoft-edge", "brave-browser", "chromium"}
	default: // Linux, etc.
		pathNames = []string{
			"google-chrome", "google-chrome-stable",
			"chromium", "chromium-browser",
			"microsoft-edge", "microsoft-edge-stable",
			"brave-browser", "brave",
		}
	}

	for _, name := range pathNames {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}

	var paths []string
	switch runtime.GOOS {
	case "windows":
		programFiles := os.Getenv("ProgramFiles")
		programFilesX86 := os.Getenv("ProgramFiles(x86)")
		localAppData := os.Getenv("LocalAppData")

		dirs := []string{programFiles, programFilesX86, localAppData}
		for _, dir := range dirs {
			if dir == "" {
				continue
			}
			paths = append(paths, filepath.Join(dir, "Google", "Chrome", "Application", "chrome.exe"))
			paths = append(paths, filepath.Join(dir, "Microsoft", "Edge", "Application", "msedge.exe"))
			paths = append(paths, filepath.Join(dir, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"))
			paths = append(paths, filepath.Join(dir, "Chromium", "Application", "chrome.exe"))
		}
	case "darwin":
		paths = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	default: // Linux
		paths = []string{
			"/usr/bin/google-chrome",
			"/usr/bin/google-chrome-stable",
			"/usr/bin/chromium",
			"/usr/bin/chromium-browser",
			"/usr/bin/microsoft-edge",
			"/usr/bin/microsoft-edge-stable",
			"/usr/bin/brave-browser",
		}
	}

	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}

	return "", fmt.Errorf("could not find a supported browser (Google Chrome, Chromium, Edge, or Brave)")
}

func getDefaultUserDataDir(browserPath string) string {
	name := strings.ToLower(filepath.Base(browserPath))
	var browserType string
	if strings.Contains(name, "edge") || strings.Contains(name, "msedge") {
		browserType = "edge"
	} else if strings.Contains(name, "brave") {
		browserType = "brave"
	} else if strings.Contains(name, "chromium") {
		browserType = "chromium"
	} else {
		browserType = "chrome"
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}

	switch runtime.GOOS {
	case "windows":
		localAppData := os.Getenv("LocalAppData")
		if localAppData == "" {
			localAppData = filepath.Join(home, "AppData", "Local")
		}
		switch browserType {
		case "edge":
			return filepath.Join(localAppData, "Microsoft", "Edge", "User Data")
		case "brave":
			return filepath.Join(localAppData, "BraveSoftware", "Brave-Browser", "User Data")
		case "chromium":
			return filepath.Join(localAppData, "Chromium", "User Data")
		default: // chrome
			return filepath.Join(localAppData, "Google", "Chrome", "User Data")
		}
	case "darwin":
		switch browserType {
		case "edge":
			return filepath.Join(home, "Library", "Application Support", "Microsoft Edge")
		case "brave":
			return filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")
		case "chromium":
			return filepath.Join(home, "Library", "Application Support", "Chromium")
		default: // chrome
			return filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
		}
	default: // Linux
		configDir, err := os.UserConfigDir()
		if err != nil {
			configDir = filepath.Join(home, ".config")
		}
		switch browserType {
		case "edge":
			return filepath.Join(configDir, "microsoft-edge")
		case "brave":
			return filepath.Join(configDir, "BraveSoftware", "Brave-Browser")
		case "chromium":
			return filepath.Join(configDir, "chromium")
		default: // chrome
			return filepath.Join(configDir, "google-chrome")
		}
	}
}

func printHelp() {
	helpLines := []string{
		"usage: gp-saml-gui [-h] [--no-verify] [-C COOKIES | -K] [-p | -g] [-c CERT]",
		"                   [--key KEY] [-v] [-q] [-x | -P | -S | -E] [-u]",
		"                   [--clientos {Windows,Linux,Mac}] [-f EXTRA] [--headless]",
		"                   [--no-system-profile] [-d] [--remote-debugging-port PORT]",
		"                   server [openconnect_extra [openconnect_extra ...]]",
		"",
		"positional arguments:",
		"  server                GlobalProtect server (portal or gateway)",
		"  openconnect_extra     Extra arguments to include in output OpenConnect command-line",
		"",
		"options:",
		"  -h, --help            show this help message and exit",
		"  --no-verify           Ignore invalid server certificate",
		"  -C, --cookies COOKIES Use and store cookies in this directory profile",
		"  -K, --no-cookies      Don't use or store cookies at all",
		"  -i, --ignore-redirects Use specified gateway hostname as server, ignoring redirects",
		"  -g, --gateway         SAML auth to gateway",
		"  -p, --portal          SAML auth to portal (default)",
		"  -c, --cert CERT       PEM file containing client certificate (and optionally private key)",
		"  -k, --key KEY         PEM file containing client private key",
		"  -v, --verbose         Increase verbosity of explanatory output (can be specified multiple times)",
		"  -q, --quiet           Reduce verbosity to a minimum",
		"  -x, --external        Launch external browser (for debugging)",
		"  -P, --pkexec-openconnect Use PolicyKit to exec openconnect",
		"  -S, --sudo-openconnect Use sudo to exec openconnect",
		"  -E, --exec-openconnect Execute openconnect directly",
		"  -u, --uri             Treat server as the complete URI of the SAML entry point",
		"  --clientos OS         clientos value to send (default: matched to platform)",
		"  -f, --field EXTRA     Extra form field(s) to pass to include in the login query string (e.g. -f name=value)",
		"  --allow-insecure-crypto Allow use of insecure renegotiation or ancient ciphers",
		"  --user-agent UA       Use the provided string as the HTTP User-Agent header",
		"  --no-proxy            Disable system proxy settings",
		"  --headless            Run the browser in headless mode",
		"  --no-system-profile   Disable using the system's default browser profile directory",
		"  -d, --remote-debug    Connect to an existing browser instance with remote debugging enabled",
		"  --remote-debugging-port PORT Port for remote debugging (default: 9222)",
	}
	for _, line := range helpLines {
		fmt.Println(line)
	}
}

func main() {
	var (
		server              string
		gateway             bool
		noVerify            bool
		cookiesPath         = expandHome("~/.gp-saml-gui-cookies")
		noCookies           bool
		ignoreRedirects     bool
		certFile            string
		keyFile             string
		verbose             int
		external            bool
		execMode            string // "exec", "sudo", "pkexec"
		uriMode             bool
		clientOS            string
		fields              = make(map[string]string)
		allowInsecureCrypto bool
		userAgent           = "PAN GlobalProtect"
		noProxy             bool
		headless            bool
		useSystemProfile    = true
		remoteDebug         bool
		remoteDebugPort     = 9222
		openconnectExtra    []string
	)

	args := os.Args[1:]
	if len(args) == 0 {
		printHelp()
		os.Exit(1)
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			openconnectExtra = append(openconnectExtra, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") {
			var name, value string
			hasValue := false
			if strings.Contains(arg, "=") {
				parts := strings.SplitN(arg, "=", 2)
				name = parts[0]
				value = parts[1]
				hasValue = true
			} else {
				name = arg
			}

			switch name {
			case "-h", "--help":
				printHelp()
				os.Exit(0)
			case "--no-verify":
				noVerify = true
			case "-C", "--cookies":
				if hasValue {
					cookiesPath = value
				} else {
					i++
					if i >= len(args) {
						log.Fatal("Option -C/--cookies requires an argument")
					}
					cookiesPath = args[i]
				}
				noCookies = false
			case "-K", "--no-cookies":
				noCookies = true
				cookiesPath = ""
			case "-i", "--ignore-redirects":
				ignoreRedirects = true
			case "-g", "--gateway":
				gateway = true
			case "-p", "--portal":
				gateway = false
			case "-c", "--cert":
				if hasValue {
					certFile = value
				} else {
					i++
					if i >= len(args) {
						log.Fatal("Option -c/--cert requires an argument")
					}
					certFile = args[i]
				}
			case "-k", "--key":
				if hasValue {
					keyFile = value
				} else {
					i++
					if i >= len(args) {
						log.Fatal("Option -k/--key requires an argument")
					}
					keyFile = args[i]
				}
			case "-v", "--verbose":
				verbose++
			case "-q", "--quiet":
				verbose = 0
			case "-x", "--external":
				external = true
			case "-P", "--pkexec-openconnect":
				execMode = "pkexec"
			case "-S", "--sudo-openconnect":
				execMode = "sudo"
			case "-E", "--exec-openconnect":
				execMode = "exec"
			case "-u", "--uri":
				uriMode = true
			case "--clientos":
				if hasValue {
					clientOS = value
				} else {
					i++
					if i >= len(args) {
						log.Fatal("Option --clientos requires an argument")
					}
					clientOS = args[i]
				}
			case "-f", "--field":
				var fVal string
				if hasValue {
					fVal = value
				} else {
					i++
					if i >= len(args) {
						log.Fatal("Option -f/--field requires an argument")
					}
					fVal = args[i]
				}
				parts := strings.SplitN(fVal, "=", 2)
				if len(parts) == 2 {
					fields[parts[0]] = parts[1]
				} else {
					fields[parts[0]] = ""
				}
			case "--allow-insecure-crypto":
				allowInsecureCrypto = true
			case "--user-agent", "--useragent":
				if hasValue {
					userAgent = value
				} else {
					i++
					if i >= len(args) {
						log.Fatal("Option --user-agent requires an argument")
					}
					userAgent = args[i]
				}
			case "--no-proxy":
				noProxy = true
			case "--headless":
				headless = true
			case "--use-system-profile":
				useSystemProfile = true
			case "--no-system-profile":
				useSystemProfile = false
			case "-d", "--remote-debug":
				remoteDebug = true
			case "--remote-debugging-port":
				remoteDebug = true
				var portStr string
				if hasValue {
					portStr = value
				} else {
					i++
					if i >= len(args) {
						log.Fatal("Option --remote-debugging-port requires an argument")
					}
					portStr = args[i]
				}
				p, err := strconv.Atoi(portStr)
				if err != nil {
					log.Fatalf("Invalid port value: %s", portStr)
				}
				remoteDebugPort = p
			default:
				log.Fatalf("Unknown flag: %s", arg)
			}
		} else {
			if server == "" {
				server = arg
			} else {
				openconnectExtra = append(openconnectExtra, arg)
			}
		}
	}

	if server == "" {
		log.Fatal("Error: server argument is required")
	}

	// Setup Client OS
	if clientOS == "" {
		switch runtime.GOOS {
		case "linux":
			clientOS = "Linux"
		case "darwin":
			clientOS = "Mac"
		default:
			clientOS = "Windows"
		}
	}

	clientOSToOCOS := map[string]string{
		"Linux":   "linux-64",
		"Mac":     "mac-intel",
		"Windows": "win",
	}
	ocos, ok := clientOSToOCOS[clientOS]
	if !ok {
		ocos = "win" // fallback
	}

	// Setup TLS Config
	tlsConfig := &tls.Config{}
	if certFile != "" {
		var cert tls.Certificate
		var err error
		if keyFile != "" {
			cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		} else {
			cert, err = tls.LoadX509KeyPair(certFile, certFile)
		}
		if err != nil {
			log.Fatalf("Error loading client certificate: %v", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	if noVerify {
		tlsConfig.InsecureSkipVerify = true
	}

	if allowInsecureCrypto {
		tlsConfig.Renegotiation = tls.RenegotiateFreelyAsClient
		tlsConfig.MinVersion = tls.VersionTLS10
	}

	// Determine interface
	interfaceName := "portal"
	if gateway {
		interfaceName = "gateway"
	}

	var samlMethod, redirectURI, htmlContent string

	if uriMode {
		samlMethod = "URI"
		redirectURI = server
	} else {
		endpointPath := "global-protect/prelogin.esp"
		if gateway {
			endpointPath = "ssl-vpn/prelogin.esp"
		}
		endpointURL := fmt.Sprintf("https://%s/%s", server, endpointPath)

		postData := url.Values{}
		postData.Set("tmp", "tmp")
		postData.Set("kerberos-support", "yes")
		postData.Set("ipv6-support", "yes")
		postData.Set("clientVer", "4100")
		postData.Set("clientos", clientOS)
		for k, v := range fields {
			postData.Set(k, v)
		}

		if verbose > 0 {
			fmt.Fprintf(os.Stderr, "Looking for SAML auth tags in response to %s...\n", endpointURL)
		}

		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: tlsConfig,
				Proxy: func() func(*http.Request) (*url.URL, error) {
					if noProxy {
						return nil
					}
					return http.ProxyFromEnvironment
				}(),
			},
		}

		resp, err := client.PostForm(endpointURL, postData)
		if err != nil {
			log.Fatalf("Error querying prelogin endpoint: %v", err)
		}
		defer resp.Body.Close()

		bodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			log.Fatalf("Error reading response body: %v", err)
		}

		var preResp PreloginResponse
		if err := xml.Unmarshal(bodyBytes, &preResp); err != nil {
			log.Fatalf("This does not appear to be a GlobalProtect prelogin response\nCheck response: %s", string(bodyBytes))
		}

		if preResp.Status != "" && preResp.Status != "Success" {
			if preResp.Msg != "" && strings.Contains(preResp.Msg, "does not exist") {
				log.Fatalf("%s interface does not exist; specify another", interfaceName)
			} else {
				log.Fatalf("Error in %s prelogin response: %s", interfaceName, preResp.Msg)
			}
		}

		if preResp.SamlAuthMethod == "" || preResp.SamlRequest == "" {
			log.Fatalf("%s prelogin response does not contain SAML tags. Try spoofing a different OS with --clientos", interfaceName)
		}

		decodedBytes, err := base64.StdEncoding.DecodeString(preResp.SamlRequest)
		if err != nil {
			log.Fatalf("Error decoding SAML request: %v", err)
		}

		samlMethod = preResp.SamlAuthMethod
		if samlMethod == "POST" {
			htmlContent = string(decodedBytes)
		} else if samlMethod == "REDIRECT" {
			redirectURI = string(decodedBytes)
		} else {
			log.Fatalf("Unknown SAML method (%s)", samlMethod)
		}
	}

	if external {
		if verbose > 0 {
			fmt.Fprintf(os.Stderr, "Got SAML %s, opening external browser for debugging...\n", samlMethod)
		}
		var openURL string
		if samlMethod == "POST" {
			openURL = "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(htmlContent))
		} else {
			openURL = redirectURI
		}
		err := openBrowser(openURL)
		if err != nil {
			log.Fatalf("Error opening browser: %v", err)
		}
		os.Exit(0)
	}

	// Prepare target URL
	var targetURL string
	if samlMethod == "POST" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			log.Fatalf("Error starting local loopback server: %v", err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		targetURL = fmt.Sprintf("http://127.0.0.1:%d/", port)

		var server *http.Server
		server = &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Write([]byte(htmlContent))
				go func() {
					time.Sleep(500 * time.Millisecond)
					server.Shutdown(context.Background())
				}()
			}),
		}
		go server.Serve(listener)
	} else {
		targetURL = redirectURI
	}

	if verbose > 0 {
		fmt.Fprintf(os.Stderr, "Got SAML %s, opening browser...\n", samlMethod)
	}

	// Find browser path
	browserPath, err := findBrowser()
	if err != nil {
		log.Fatalf("Error: %v\n\nPlease install Google Chrome, Chromium, Microsoft Edge, or Brave.", err)
	}

	if verbose > 1 {
		fmt.Fprintf(os.Stderr, "Using browser executable: %s\n", browserPath)
	}

	// Define custom allocator options based on chromedp.DefaultExecAllocatorOptions
	// but omitting Flag("disable-extensions", true) to keep extensions (e.g. Bitwarden) enabled.
	customOpts := []chromedp.ExecAllocatorOption{
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("enable-features", "NetworkService,NetworkServiceInProcess"),
		chromedp.Flag("disable-background-timer-throttling", true),
		chromedp.Flag("disable-backgrounding-occluded-windows", true),
		chromedp.Flag("disable-breakpad", true),
		chromedp.Flag("disable-client-side-phishing-detection", true),
		chromedp.Flag("disable-component-extensions-with-background-pages", true),
		chromedp.Flag("disable-default-apps", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-features", "TranslateUI,BraveAds,BraveRewards"),
		chromedp.Flag("disable-hang-monitor", true),
		chromedp.Flag("disable-ipc-flooding-protection", true),
		chromedp.Flag("disable-popup-blocking", true),
		chromedp.Flag("disable-prompt-on-repost", true),
		chromedp.Flag("disable-renderer-backgrounding", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("force-color-profile", "srgb"),
		chromedp.Flag("metrics-recording-only", true),
		chromedp.Flag("safebrowsing-disable-auto-update", true),
		chromedp.Flag("enable-automation", true),
		chromedp.Flag("password-store", "basic"),
		chromedp.Flag("use-mock-keychain", true),
	}

	initBrowser := func(useSystem bool) (context.Context, context.Context, context.CancelFunc, context.CancelFunc, error) {
		var currentOpts []chromedp.ExecAllocatorOption
		currentOpts = append(currentOpts, customOpts...)
		currentOpts = append(currentOpts, chromedp.ExecPath(browserPath))
		currentOpts = append(currentOpts, chromedp.UserAgent(userAgent))

		if noVerify {
			currentOpts = append(currentOpts, chromedp.Flag("ignore-certificate-errors", true))
		}
		if noProxy {
			currentOpts = append(currentOpts, chromedp.Flag("no-proxy-server", true))
		}
		if headless {
			currentOpts = append(currentOpts, chromedp.Flag("headless", true))
		} else {
			currentOpts = append(currentOpts, chromedp.Flag("headless", false))
		}

		if useSystem {
			systemDir := getDefaultUserDataDir(browserPath)
			if systemDir != "" {
				currentOpts = append(currentOpts, chromedp.UserDataDir(systemDir))
			} else {
				return nil, nil, nil, nil, fmt.Errorf("could not locate system profile")
			}
		} else {
			if verbose > 0 {
				fmt.Fprintln(os.Stderr, "WARNING: Not using the system browser profile. Extensions (like password managers) and system cookies will not be available.")
			}
			if !noCookies && cookiesPath != "" {
				profileDir := cookiesPath
				if fi, err := os.Stat(cookiesPath); err == nil && !fi.IsDir() {
					profileDir = cookiesPath + "_profile"
				} else if err != nil && os.IsNotExist(err) {
					profileDir = cookiesPath + "_profile"
				}
				currentOpts = append(currentOpts, chromedp.UserDataDir(profileDir))
			}
		}

		ac, cAlloc := chromedp.NewExecAllocator(context.Background(), currentOpts...)
		c, cCtx := chromedp.NewContext(ac)
		return ac, c, cAlloc, cCtx, nil
	}

	var (
		samlUsername                 string
		preloginCookie               string
		portalUserauthcookie         string
		portalPrelogonuserauthcookie string
		redirectedServer             string
		success                      bool
		mu                           sync.Mutex
	)

	doneChan := make(chan struct{})
	var once sync.Once
	closeOnce := func() {
		once.Do(func() {
			close(doneChan)
		})
	}

	setupListener := func(c context.Context) {
		chromedp.ListenTarget(c, func(ev interface{}) {
			switch ev := ev.(type) {
			case *network.EventResponseReceived:
				mu.Lock()
				defer mu.Unlock()

				u, err := url.Parse(ev.Response.URL)
				if err == nil && u.Host != "" {
					redirectedServer = u.Host
				}

				// Sniff headers
				for k, vVal := range ev.Response.Headers {
					kLower := strings.ToLower(k)
					v, ok := vVal.(string)
					if !ok {
						continue
					}

					if kLower == "saml-username" {
						samlUsername = v
					} else if kLower == "prelogin-cookie" {
						preloginCookie = v
					} else if kLower == "portal-userauthcookie" {
						portalUserauthcookie = v
					} else if kLower == "portal-prelogonuserauthcookie" {
						portalPrelogonuserauthcookie = v
					}
				}

				if verbose > 1 {
					fmt.Fprintf(os.Stderr, "[PAGE] Finished loading page %s\n", ev.Response.URL)
				}

				if samlUsername != "" && (preloginCookie != "" || portalUserauthcookie != "" || portalPrelogonuserauthcookie != "") {
					success = true
					closeOnce()
					return
				}

				// Sniff body (if it is HTML)
				contentType, _ := ev.Response.Headers["Content-Type"].(string)
				if contentType == "" {
					contentType, _ = ev.Response.Headers["content-type"].(string)
				}

				if strings.HasPrefix(strings.ToLower(contentType), "text/html") {
					reqID := ev.RequestID
					go func() {
						var bodyBytes []byte
						err := chromedp.Run(c, chromedp.ActionFunc(func(ctx context.Context) error {
							var err error
							bodyBytes, err = network.GetResponseBody(reqID).Do(ctx)
							return err
						}))
						if err != nil {
							return
						}

						mu.Lock()
						defer mu.Unlock()

						comments := findHTMLComments(string(bodyBytes))
						foundAny := false
						for _, comment := range comments {
							tags := parseSAMLTagsFromComment(comment)
							for k, v := range tags {
								if k == "saml-username" {
									samlUsername = v
									foundAny = true
								} else if k == "prelogin-cookie" {
									preloginCookie = v
									foundAny = true
								} else if k == "portal-userauthcookie" {
									portalUserauthcookie = v
									foundAny = true
								} else if k == "portal-prelogonuserauthcookie" {
									portalPrelogonuserauthcookie = v
									foundAny = true
								}
							}
						}

						if foundAny && samlUsername != "" && (preloginCookie != "" || portalUserauthcookie != "" || portalPrelogonuserauthcookie != "") {
							success = true
							closeOnce()
						}
					}()
				}
			}
		})
	}

	var ctx context.Context
	var cancelAlloc context.CancelFunc
	var cancelCtx context.CancelFunc

	defer func() {
		if cancelCtx != nil {
			cancelCtx()
		}
		if cancelAlloc != nil {
			cancelAlloc()
		}
	}()

	var initErr error
	var runErr error

	if remoteDebug {
		browserPath, err := findBrowser()
		var launchCmd string
		var inspectURI string
		if err == nil {
			browserName := filepath.Base(browserPath)
			inspectURI = "chrome://inspect/#remote-debugging"
			if strings.Contains(strings.ToLower(browserName), "edge") {
				inspectURI = "edge://inspect/#remote-debugging"
			} else if strings.Contains(strings.ToLower(browserName), "brave") {
				inspectURI = "brave://inspect/#remote-debugging"
			}

			// Format a helper run command for the user
			switch runtime.GOOS {
			case "windows":
				launchCmd = fmt.Sprintf("start %s --remote-debugging-port=%d", browserName, remoteDebugPort)
			case "darwin":
				if strings.Contains(strings.ToLower(browserName), "chrome") {
					launchCmd = fmt.Sprintf("open -a \"Google Chrome\" --args --remote-debugging-port=%d", remoteDebugPort)
				} else if strings.Contains(strings.ToLower(browserName), "edge") {
					launchCmd = fmt.Sprintf("open -a \"Microsoft Edge\" --args --remote-debugging-port=%d", remoteDebugPort)
				} else {
					launchCmd = fmt.Sprintf("%q --remote-debugging-port=%d", browserPath, remoteDebugPort)
				}
			default: // Linux
				launchCmd = fmt.Sprintf("%s --remote-debugging-port=%d", browserName, remoteDebugPort)
			}
		} else {
			inspectURI = "chrome://inspect/#remote-debugging"
			launchCmd = fmt.Sprintf("<browser-executable> --remote-debugging-port=%d", remoteDebugPort)
		}

		fmt.Fprintln(os.Stderr, "=== REMOTE DEBUGGING MODE ===")
		fmt.Fprintf(os.Stderr, "Please ensure your browser is running with remote debugging enabled on port %d.\n", remoteDebugPort)
		fmt.Fprintf(os.Stderr, "Command to run:\n  %s\n\n", launchCmd)
		fmt.Fprintf(os.Stderr, "You can verify the connection status or configure port forwarding by visiting:\n  %s\n\n", inspectURI)

		for {
			fmt.Fprintf(os.Stderr, "Checking connection to 127.0.0.1:%d...\n", remoteDebugPort)
			if checkBrowserConnection(remoteDebugPort) {
				fmt.Fprintln(os.Stderr, "Success! Connected to browser.")
				break
			}

			fmt.Fprintf(os.Stderr, "Error: Could not connect to browser debugging port on 127.0.0.1:%d.\n", remoteDebugPort)
			fmt.Fprint(os.Stderr, "Would you like to try again? [Y/n]: ")
			var response string
			_, scanErr := fmt.Scanln(&response)
			if scanErr != nil {
				// If scanning fails (e.g. empty line/enter), treat it as "yes"
				response = "y"
			}
			response = strings.ToLower(strings.TrimSpace(response))
			if response == "n" || response == "no" {
				fmt.Fprintln(os.Stderr, "Exiting.")
				os.Exit(1)
			}
		}

		devtoolsWsURL := fmt.Sprintf("ws://127.0.0.1:%d", remoteDebugPort)
		var ac context.Context
		ac, cancelAlloc = chromedp.NewRemoteAllocator(context.Background(), devtoolsWsURL)
		ctx, cancelCtx = chromedp.NewContext(ac)
	} else {
		usingSystem := useSystemProfile
		_, c, cAlloc, cCtx, err := initBrowser(usingSystem)
		initErr = err
		if initErr == nil {
			ctx = c
			cancelAlloc = cAlloc
			cancelCtx = cCtx
		}
	}

	if initErr == nil {
		setupListener(ctx)
		runErr = chromedp.Run(ctx,
			network.Enable(),
			chromedp.Navigate(targetURL),
		)
	}

	if initErr != nil || runErr != nil {
		if !remoteDebug && useSystemProfile {
			fmt.Fprintln(os.Stderr, "WARNING: Failed to start browser with system profile (likely because the browser is already running).")
			fmt.Fprintln(os.Stderr, "Falling back to the custom persistent profile...")
			if cancelCtx != nil {
				cancelCtx()
			}
			if cancelAlloc != nil {
				cancelAlloc()
			}

			_, c, cAlloc, cCtx, err := initBrowser(false)
			initErr = err
			if initErr != nil {
				log.Fatalf("Error initializing fallback browser: %v", initErr)
			}
			ctx = c
			cancelAlloc = cAlloc
			cancelCtx = cCtx
			setupListener(ctx)
			runErr = chromedp.Run(ctx,
				network.Enable(),
				chromedp.Navigate(targetURL),
			)
			if runErr != nil {
				log.Fatalf("Error starting fallback browser: %v", runErr)
			}
		} else {
			if initErr != nil {
				log.Fatalf("Error initializing browser: %v", initErr)
			}
			log.Fatalf("Error starting browser: %v\n\nIf you are running in a headless or terminal-only environment (e.g. SSH, Docker), make sure you have Google Chrome or Chromium installed, and run with the --headless flag.", runErr)
		}
	}

	select {
	case <-doneChan:
		cancelCtx()
	case <-ctx.Done():
		if !success {
			fmt.Fprintln(os.Stderr, "Login window closed by user.")
			os.Exit(1)
		}
	}

	if !success {
		log.Fatal("Login window closed without producing SAML cookies.")
	}

	finalServer := server
	if !ignoreRedirects && redirectedServer != "" {
		finalServer = redirectedServer
	}

	var cookieName, cookieVal string
	var finalInterface string

	if preloginCookie != "" {
		cookieName = "prelogin-cookie"
		cookieVal = preloginCookie
		finalInterface = "gateway"
	} else if portalUserauthcookie != "" {
		cookieName = "portal-userauthcookie"
		cookieVal = portalUserauthcookie
		finalInterface = "portal"
	} else if portalPrelogonuserauthcookie != "" {
		cookieName = "portal-prelogonuserauthcookie"
		cookieVal = portalPrelogonuserauthcookie
		finalInterface = "portal"
	} else {
		log.Fatal("Didn't get an expected cookie. Something went wrong.")
	}

	urlpath := interfaceName + ":" + cookieName
	openconnectArgs := []string{
		"--protocol=gp",
		"--user=" + samlUsername,
		"--os=" + ocos,
		"--usergroup=" + urlpath,
		"--passwd-on-stdin",
		finalServer,
	}

	if allowInsecureCrypto {
		openconnectArgs = append([]string{"--allow-insecure-crypto"}, openconnectArgs...)
	}
	if userAgent != "" {
		openconnectArgs = append([]string{"--useragent=" + userAgent}, openconnectArgs...)
	}
	if certFile != "" {
		if keyFile != "" {
			openconnectArgs = append([]string{"--sslkey=" + keyFile}, openconnectArgs...)
		}
		openconnectArgs = append([]string{"--certificate=" + certFile}, openconnectArgs...)
	}
	if noProxy {
		openconnectArgs = append([]string{"--no-proxy"}, openconnectArgs...)
	}
	openconnectArgs = append(openconnectArgs, openconnectExtra...)

	openconnectCommand := fmt.Sprintf("    echo %s |\n        sudo openconnect %s",
		shellQuote(cookieVal), strings.Join(mapSlice(openconnectArgs, shellQuote), " "))

	if verbose > 0 {
		if finalServer != server && !uriMode {
			if ignoreRedirects {
				fmt.Fprintf(os.Stderr, "IMPORTANT: During the SAML auth, you were redirected from %s to %s, however the redirection was ignored because you specified --ignore-redirects.\n\n", server, finalServer)
			} else {
				fmt.Fprintf(os.Stderr, "IMPORTANT: During the SAML auth, you were redirected from %s to %s. This probably means you should specify %s as the server for final connection.\n\n", server, finalServer, finalServer)
			}
		}
		if finalInterface != interfaceName && !uriMode {
			fmt.Fprintf(os.Stderr, "IMPORTANT: We started with SAML auth to the %s interface, but received a cookie that's often associated with the %s interface. You should probably try both.\n\n", interfaceName, finalInterface)
		}

		fmt.Fprintln(os.Stderr, "\nSAML response converted to OpenConnect command line invocation:")
		fmt.Fprintln(os.Stderr, openconnectCommand)
	}

	if execMode != "" {
		fmt.Fprintf(os.Stderr, "Launching OpenConnect with %s, equivalent to:\n%s\n", execMode, openconnectCommand)

		var cmd *exec.Cmd
		if execMode == "pkexec" {
			cmd = exec.Command("pkexec", append([]string{"--user", "root", "openconnect"}, openconnectArgs...)...)
		} else if execMode == "sudo" {
			cmd = exec.Command("sudo", append([]string{"openconnect"}, openconnectArgs...)...)
		} else {
			cmd = exec.Command("openconnect", openconnectArgs...)
		}

		cmd.Stdin = strings.NewReader(cookieVal)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			log.Fatalf("Error running openconnect: %v", err)
		}
	} else {
		// print standard env output
		fmt.Printf("HOST=%s\n", shellQuote("https://"+finalServer+"/"+urlpath))
		fmt.Printf("USER=%s\n", shellQuote(samlUsername))
		fmt.Printf("COOKIE=%s\n", shellQuote(cookieVal))
		fmt.Printf("OS=%s\n", shellQuote(ocos))
	}
}

func mapSlice(slice []string, f func(string) string) []string {
	res := make([]string, len(slice))
	for i, v := range slice {
		res[i] = f(v)
	}
	return res
}

func checkBrowserConnection(port int) bool {
	client := &http.Client{Timeout: 1 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/version", port))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}
