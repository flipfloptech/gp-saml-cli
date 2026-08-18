package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
)

type PreloginResponse struct {
	XMLName        xml.Name `xml:"prelogin-response"`
	Status         string   `xml:"status"`
	Msg            string   `xml:"msg"`
	SamlAuthMethod string   `xml:"saml-auth-method"`
	SamlRequest    string   `xml:"saml-request"`
}

type PortalPolicy struct {
	XMLName                      xml.Name             `xml:"policy"`
	UserEmail                    string               `xml:"user-email"`
	PortalUserauthcookie         string               `xml:"portal-userauthcookie"`
	PortalPrelogonuserauthcookie string               `xml:"portal-prelogonuserauthcookie"`
	Gateways                     []PortalGatewayEntry `xml:"gateways>external>list>entry"`
	Gateways6                    []PortalGatewayEntry `xml:"gateways6>external>list>entry"`
}

type PortalGatewayEntry struct {
	Name        string `xml:"name,attr"`
	Description string `xml:"description"`
}

type PortalGateway struct {
	Host        string
	Description string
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

func parsePortalGateways(body []byte) ([]PortalGateway, string, error) {
	var policy PortalPolicy
	if err := xml.Unmarshal(body, &policy); err != nil {
		return nil, "", err
	}
	if policy.XMLName.Local != "policy" {
		return nil, "", fmt.Errorf("unexpected portal config root element %q", policy.XMLName.Local)
	}

	entries := append(append([]PortalGatewayEntry{}, policy.Gateways...), policy.Gateways6...)
	seen := make(map[string]bool, len(entries))
	gateways := make([]PortalGateway, 0, len(entries))
	for _, entry := range entries {
		host := strings.TrimSpace(entry.Name)
		description := strings.TrimSpace(entry.Description)
		if host == "" {
			continue
		}

		key := host + "\x00" + description
		if seen[key] {
			continue
		}
		seen[key] = true
		gateways = append(gateways, PortalGateway{Host: host, Description: description})
	}

	sort.Slice(gateways, func(i, j int) bool {
		if gateways[i].Description == gateways[j].Description {
			return gateways[i].Host < gateways[j].Host
		}
		if gateways[i].Description == "" {
			return false
		}
		if gateways[j].Description == "" {
			return true
		}
		return gateways[i].Description < gateways[j].Description
	})

	return gateways, strings.TrimSpace(policy.UserEmail), nil
}

func formatPortalGatewayList(gateways []PortalGateway) string {
	var builder strings.Builder
	builder.WriteString("Portal mode discovered these gateways:\n")
	for _, gateway := range gateways {
		if gateway.Description != "" {
			fmt.Fprintf(&builder, "  %s => %s\n", gateway.Description, gateway.Host)
		} else {
			fmt.Fprintf(&builder, "  %s\n", gateway.Host)
		}
	}
	builder.WriteString("\nReconnect in the default gateway mode using one of the hosts above. Example:\n")
	fmt.Fprintf(&builder, "  gp-saml-cli %s\n", gateways[0].Host)
	return builder.String()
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

func printHelp() {
	helpLines := []string{
		"usage: gp-saml-cli [-h] [--no-verify] [-g | -p] [-c CERT] [--key KEY]",
		"                   [-v] [-q] [-u] [--clientos {Windows,Linux,Mac}]",
		"                   [-f EXTRA] [--remote-debugging-port PORT] server",
		"                   [openconnect_extra [openconnect_extra ...]]",
		"",
		"positional arguments:",
		"  server                GlobalProtect server (gateway by default; use --portal for portals)",
		"  openconnect_extra     Extra arguments to include in output OpenConnect command-line",
		"",
		"options:",
		"  -h, --help            show this help message and exit",
		"  --no-verify           Ignore invalid server certificate",
		"  -i, --ignore-redirects Use specified gateway hostname as server, ignoring redirects",
		"  -g, --gateway         SAML auth to gateway (default)",
		"  -p, --portal          SAML auth to portal and list available gateways",
		"  -c, --cert CERT       PEM file containing client certificate (and optionally private key)",
		"  -k, --key KEY         PEM file containing client private key",
		"  -v, --verbose         Increase verbosity of explanatory output (can be specified multiple times)",
		"  -q, --quiet           Reduce verbosity to a minimum",
		"  -u, --uri             Treat server as the complete URI of the SAML entry point",
		"  --clientos OS         clientos value to send (default: matched to platform)",
		"  -f, --field EXTRA     Extra form field(s) to pass to include in the login query string (e.g. -f name=value)",
		"  --allow-insecure-crypto Allow use of insecure renegotiation or ancient ciphers",
		"  --user-agent UA       Use the provided string as the HTTP User-Agent header",
		"  --no-proxy            Disable system proxy settings",
		"  --remote-debugging-port PORT Port for browser remote debugging (default: 9222)",
		"  --debug [FILE]        Enable debug logging to file (default: gp-saml-cli.log)",
	}
	for _, line := range helpLines {
		fmt.Println(line)
	}
}

func main() {
	var (
		server              string
		gateway             = true
		noVerify            bool
		ignoreRedirects     bool
		certFile            string
		keyFile             string
		verbose             int
		uriMode             bool
		clientOS            string
		fields              = make(map[string]string)
		allowInsecureCrypto bool
		userAgent           = "PAN GlobalProtect/6.1.4-711 (Microsoft Windows 11 Pro , 64-bit) Mozilla/5.0 (Windows NT 6.2; Win64; x64; Trident/7.0; rv:11.0) like Gecko"
		noProxy             bool
		remoteDebugPort     = 9222
		openconnectExtra    []string
		debugMode           bool
		debugFile           string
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
			case "--remote-debugging-port":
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
			case "--debug":
				debugMode = true
				if hasValue {
					debugFile = value
				} else {
					if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
						i++
						debugFile = args[i]
					} else {
						debugFile = "gp-saml-cli.log"
					}
				}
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

	if debugMode {
		logFile, err := os.OpenFile(debugFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Fatalf("Error opening debug log file %s: %v", debugFile, err)
		}
		oldStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			log.Fatalf("Error creating pipe for stderr redirection: %v", err)
		}
		os.Stderr = w
		log.SetOutput(w)
		go func() {
			io.Copy(io.MultiWriter(oldStderr, logFile), r)
		}()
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
	interfaceName := "gateway"
	if !gateway {
		interfaceName = "portal"
	}

	var samlMethod, redirectURI, htmlContent string

	if uriMode {
		samlMethod = "URI"
		redirectURI = server
	} else {
		endpointPath := "ssl-vpn/prelogin.esp"
		if !gateway {
			endpointPath = "global-protect/prelogin.esp"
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

		req, err := http.NewRequest("POST", endpointURL, strings.NewReader(postData.Encode()))
		if err != nil {
			log.Fatalf("Error creating prelogin request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if userAgent != "" {
			req.Header.Set("User-Agent", userAgent)
		}

		resp, err := client.Do(req)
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
				otherInterfaceFlag := "--gateway"
				if gateway {
					otherInterfaceFlag = "--portal"
				}
				log.Fatalf("%s interface does not exist; specify %s instead", interfaceName, otherInterfaceFlag)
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

	var (
		samlUsername                 string
		preloginCookie               string
		portalUserauthcookie         string
		portalPrelogonuserauthcookie string
		portalGateways               []PortalGateway
		portalUserEmail              string
		redirectedServer             string
		success                      bool
		mu                           sync.Mutex
		postAuthPageReached          bool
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
			case *page.EventFrameRequestedNavigation:
				mu.Lock()
				urlStr := ev.URL
				lowerURL := strings.ToLower(urlStr)

				if verbose > 1 {
					fmt.Fprintf(os.Stderr, "[PAGE_NAV] Frame requested navigation to %s\n", urlStr)
				}

				var base64Part string
				if strings.HasPrefix(lowerURL, "globalprotectcallback://") {
					base64Part = urlStr[len("globalprotectcallback://"):]
				} else if strings.HasPrefix(lowerURL, "globalprotectcallback:") {
					base64Part = urlStr[len("globalprotectcallback:"):]
				}

				if base64Part != "" {
					if verbose > 0 {
						fmt.Fprintf(os.Stderr, "[SAML] Detected custom callback URL in navigation: %s\n", urlStr)
					}
					decodedPart, err := url.QueryUnescape(base64Part)
					if err == nil {
						base64Part = decodedPart
					}
					base64Part = strings.TrimRight(base64Part, "/")
					base64Part = strings.TrimSpace(base64Part)

					htmlBytes, decodeErr := base64.StdEncoding.DecodeString(base64Part)
					if decodeErr != nil {
						htmlBytes, decodeErr = base64.URLEncoding.DecodeString(base64Part)
					}

					if decodeErr == nil {
						if verbose > 1 {
							fmt.Fprintf(os.Stderr, "[SAML] Decoded callback HTML: %s\n", string(htmlBytes))
						}
						comments := findHTMLComments(string(htmlBytes))
						for _, comment := range comments {
							tags := parseSAMLTagsFromComment(comment)
							for k, v := range tags {
								if k == "saml-username" {
									samlUsername = v
								} else if k == "prelogin-cookie" {
									preloginCookie = v
								} else if k == "portal-userauthcookie" {
									portalUserauthcookie = v
								} else if k == "portal-prelogonuserauthcookie" {
									portalPrelogonuserauthcookie = v
								}
							}
						}
					} else {
						if verbose > 0 {
							fmt.Fprintf(os.Stderr, "[SAML] Failed to decode base64 callback: %v\n", decodeErr)
						}
					}
				}

				hasCookie := preloginCookie != "" || portalUserauthcookie != "" || portalPrelogonuserauthcookie != ""
				if hasCookie && (samlUsername != "" || postAuthPageReached) {
					success = true
					mu.Unlock()
					closeOnce()
				} else {
					mu.Unlock()
				}

			case *network.EventRequestWillBeSent:
				mu.Lock()

				urlStr := ev.Request.URL
				lowerURL := strings.ToLower(urlStr)

				if verbose > 1 {
					fmt.Fprintf(os.Stderr, "[REQUEST] Sending request to %s\n", urlStr)
				}

				// Check for custom protocol scheme redirect
				var base64Part string
				if strings.HasPrefix(lowerURL, "globalprotectcallback://") {
					base64Part = urlStr[len("globalprotectcallback://"):]
				} else if strings.HasPrefix(lowerURL, "globalprotectcallback:") {
					base64Part = urlStr[len("globalprotectcallback:"):]
				}

				if base64Part != "" {
					if verbose > 0 {
						fmt.Fprintf(os.Stderr, "[SAML] Detected custom callback URL: %s\n", urlStr)
					}
					decodedPart, err := url.QueryUnescape(base64Part)
					if err == nil {
						base64Part = decodedPart
					}
					base64Part = strings.TrimRight(base64Part, "/")
					base64Part = strings.TrimSpace(base64Part)

					htmlBytes, decodeErr := base64.StdEncoding.DecodeString(base64Part)
					if decodeErr != nil {
						htmlBytes, decodeErr = base64.URLEncoding.DecodeString(base64Part)
					}

					if decodeErr == nil {
						if verbose > 1 {
							fmt.Fprintf(os.Stderr, "[SAML] Decoded callback HTML: %s\n", string(htmlBytes))
						}
						comments := findHTMLComments(string(htmlBytes))
						for _, comment := range comments {
							tags := parseSAMLTagsFromComment(comment)
							for k, v := range tags {
								if k == "saml-username" {
									samlUsername = v
								} else if k == "prelogin-cookie" {
									preloginCookie = v
								} else if k == "portal-userauthcookie" {
									portalUserauthcookie = v
								} else if k == "portal-prelogonuserauthcookie" {
									portalPrelogonuserauthcookie = v
								}
							}
						}
					} else {
						if verbose > 0 {
							fmt.Fprintf(os.Stderr, "[SAML] Failed to decode base64 callback: %v\n", decodeErr)
						}
					}
				}

				if ev.RedirectResponse != nil {
					u, err := url.Parse(ev.RedirectResponse.URL)
					if err == nil && u.Host != "" {
						redirectedServer = u.Host
					}

					for k, vVal := range ev.RedirectResponse.Headers {
						kLower := strings.ToLower(k)
						v := strings.TrimSpace(fmt.Sprintf("%v", vVal))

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

					if strings.Contains(ev.RedirectResponse.URL, "getsoftwarepage.esp") || strings.Contains(ev.RedirectResponse.URL, "getconfig.esp") {
						postAuthPageReached = true
					}
					if strings.Contains(ev.Request.URL, "getsoftwarepage.esp") || strings.Contains(ev.Request.URL, "getconfig.esp") {
						postAuthPageReached = true
					}

					if verbose > 1 {
						fmt.Fprintf(os.Stderr, "[REDIRECT] Received redirect response from %s\n", ev.RedirectResponse.URL)
						for k, vVal := range ev.RedirectResponse.Headers {
							fmt.Fprintf(os.Stderr, "  Header %s: %v\n", k, vVal)
						}
					}

					hasCookie := preloginCookie != "" || portalUserauthcookie != "" || portalPrelogonuserauthcookie != ""
					if hasCookie && (samlUsername != "" || postAuthPageReached) {
						success = true
						mu.Unlock()
						closeOnce()
					} else {
						mu.Unlock()
					}
				} else {
					if strings.Contains(ev.Request.URL, "getsoftwarepage.esp") || strings.Contains(ev.Request.URL, "getconfig.esp") {
						postAuthPageReached = true
					}
					hasCookie := preloginCookie != "" || portalUserauthcookie != "" || portalPrelogonuserauthcookie != ""
					if hasCookie && (samlUsername != "" || postAuthPageReached) {
						success = true
						mu.Unlock()
						closeOnce()
					} else {
						mu.Unlock()
					}
				}

			case *network.EventResponseReceived:
				mu.Lock()

				u, err := url.Parse(ev.Response.URL)
				if err == nil && u.Host != "" {
					redirectedServer = u.Host
				}

				// Sniff headers
				for k, vVal := range ev.Response.Headers {
					kLower := strings.ToLower(k)
					v := strings.TrimSpace(fmt.Sprintf("%v", vVal))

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

				if strings.Contains(ev.Response.URL, "getsoftwarepage.esp") || strings.Contains(ev.Response.URL, "getconfig.esp") {
					postAuthPageReached = true
				}

				if verbose > 1 {
					fmt.Fprintf(os.Stderr, "[PAGE] Finished loading page %s\n", ev.Response.URL)
					for k, vVal := range ev.Response.Headers {
						fmt.Fprintf(os.Stderr, "  Header %s: %v\n", k, vVal)
					}
				}

				hasCookie := preloginCookie != "" || portalUserauthcookie != "" || portalPrelogonuserauthcookie != ""

				if hasCookie && (samlUsername != "" || postAuthPageReached) {
					success = true
					mu.Unlock()
					closeOnce()
					return
				}
				mu.Unlock()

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

						hasCookie := preloginCookie != "" || portalUserauthcookie != "" || portalPrelogonuserauthcookie != ""
						if (foundAny || postAuthPageReached) && hasCookie && (samlUsername != "" || postAuthPageReached) {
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

	var devtoolsWsURL string
	for {
		fmt.Fprintf(os.Stderr, "Checking connection to 127.0.0.1:%d...\n", remoteDebugPort)
		if !checkBrowserConnection(remoteDebugPort) {
			fmt.Fprintf(os.Stderr, "Error: Could not connect to browser debugging port on 127.0.0.1:%d.\n", remoteDebugPort)
		} else {
			devtoolsWsURL, err = getBrowserWebSocketURL(remoteDebugPort)
			if err == nil {
				fmt.Fprintln(os.Stderr, "Success! Connected to browser.")
				break
			}

			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		}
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

	if verbose > 1 {
		fmt.Fprintf(os.Stderr, "Connecting to browser WebSocket URL: %s\n", devtoolsWsURL)
	}
	var ac context.Context
	ac, cancelAlloc = chromedp.NewRemoteAllocator(context.Background(), devtoolsWsURL)
	ctx, cancelCtx = chromedp.NewContext(ac)

	setupListener(ctx)
	runErr := chromedp.Run(ctx,
		network.Enable(),
		emulation.SetUserAgentOverride(userAgent),
		page.Enable(),
		chromedp.Navigate(targetURL),
	)

	if runErr != nil && !success {
		log.Fatalf("Error running remote browser: %v", runErr)
	}

	// Start background cookie polling ONLY after the browser context is initialized by the main thread
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-doneChan:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if ctx.Err() != nil {
					return
				}
				var cookies []*network.Cookie
				_ = chromedp.Run(ctx, chromedp.ActionFunc(func(c context.Context) error {
					var err error
					cookies, err = storage.GetCookies().Do(c)
					return err
				}))

				var htmlContent string
				_ = chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.outerHTML`, &htmlContent))

				if len(cookies) > 0 || htmlContent != "" {
					mu.Lock()
					for _, cookie := range cookies {
						nameLower := strings.ToLower(cookie.Name)
						if nameLower == "prelogin-cookie" {
							preloginCookie = cookie.Value
						} else if nameLower == "portal-userauthcookie" {
							portalUserauthcookie = cookie.Value
						} else if nameLower == "portal-prelogonuserauthcookie" {
							portalPrelogonuserauthcookie = cookie.Value
						} else if nameLower == "saml-username" {
							samlUsername = cookie.Value
						} else if samlUsername == "" && (strings.Contains(nameLower, "username") || nameLower == "user" || nameLower == "login" || nameLower == "email") {
							samlUsername = cookie.Value
						}
					}
					if htmlContent != "" {
						comments := findHTMLComments(htmlContent)
						for _, comment := range comments {
							tags := parseSAMLTagsFromComment(comment)
							for k, v := range tags {
								if k == "saml-username" {
									samlUsername = v
								} else if k == "prelogin-cookie" {
									preloginCookie = v
								} else if k == "portal-userauthcookie" {
									portalUserauthcookie = v
								} else if k == "portal-prelogonuserauthcookie" {
									portalPrelogonuserauthcookie = v
								}
							}
						}
					}
					hasCookie := preloginCookie != "" || portalUserauthcookie != "" || portalPrelogonuserauthcookie != ""
					if verbose > 1 {
						fmt.Fprintf(os.Stderr, "[DEBUG COOKIES] hasCookie=%v, samlUsername=%q, postAuthPageReached=%v\n", hasCookie, samlUsername, postAuthPageReached)
						if len(cookies) > 0 {
							for _, cookie := range cookies {
								fmt.Fprintf(os.Stderr, "  Cookie %s = %s\n", cookie.Name, cookie.Value)
							}
						}
					}
					if hasCookie && (samlUsername != "" || postAuthPageReached) {
						success = true
						mu.Unlock()
						closeOnce()
						return
					}
					mu.Unlock()
				}
			}
		}
	}()

	select {
	case <-doneChan:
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

	if interfaceName == "portal" {
		var pageXML string
		if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.outerHTML`, &pageXML)); err == nil && pageXML != "" {
			portalGateways, portalUserEmail, err = parsePortalGateways([]byte(pageXML))
			if err != nil && verbose > 1 {
				fmt.Fprintf(os.Stderr, "[PORTAL] Failed to parse portal config: %v\n", err)
			}
		}

		if len(portalGateways) == 0 {
			log.Fatal("Portal mode did not return any gateways. Retry against a portal host or fall back to a known gateway host.")
		}

		if verbose > 0 && portalUserEmail != "" && samlUsername != "" && !strings.EqualFold(portalUserEmail, samlUsername) {
			fmt.Fprintf(os.Stderr, "Portal config reported user %q.\n", portalUserEmail)
		}

		fmt.Println(formatPortalGatewayList(portalGateways))
		return
	}

	if samlUsername == "" {
		fmt.Fprintln(os.Stderr, "\nSAML username could not be automatically detected.")
		for samlUsername == "" {
			fmt.Fprint(os.Stderr, "Please enter your SAML username: ")
			var input string
			_, err := fmt.Scanln(&input)
			if err != nil && err.Error() != "unexpected newline" {
				log.Fatalf("Error reading username: %v", err)
			}
			samlUsername = strings.TrimSpace(input)
		}
	}

	var cookieName, cookieVal string

	if preloginCookie != "" {
		cookieName = "prelogin-cookie"
		cookieVal = preloginCookie
	} else if portalUserauthcookie != "" {
		cookieName = "portal-userauthcookie"
		cookieVal = portalUserauthcookie
	} else if portalPrelogonuserauthcookie != "" {
		cookieName = "portal-prelogonuserauthcookie"
		cookieVal = portalPrelogonuserauthcookie
	} else {
		log.Fatal("Didn't get an expected cookie. Something went wrong.")
	}

	urlpath := interfaceName + ":" + cookieName
	openconnectArgs := buildOpenconnectArgs(samlUsername, ocos, urlpath, allowInsecureCrypto, userAgent, certFile, keyFile, noProxy, openconnectExtra, finalServer)

	openconnectCommand := fmt.Sprintf("    echo %s |\n        sudo openconnect %s",
		shellQuote(cookieVal), strings.Join(mapSlice(openconnectArgs, shellQuote), " "))

	// Output the generated openconnect command to stdout
	fmt.Println(strings.TrimSpace(openconnectCommand))
}

func mapSlice(slice []string, f func(string) string) []string {
	res := make([]string, len(slice))
	for i, v := range slice {
		res[i] = f(v)
	}
	return res
}

func buildOpenconnectArgs(samlUsername, ocos, urlpath string, allowInsecureCrypto bool, userAgent string, certFile, keyFile string, noProxy bool, openconnectExtra []string, finalServer string) []string {
	openconnectArgs := []string{
		"--protocol=gp",
		"--user=" + samlUsername,
		"--os=" + ocos,
		"--usergroup=" + urlpath,
		"--passwd-on-stdin",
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
	openconnectArgs = append(openconnectArgs, finalServer)

	return openconnectArgs
}

func checkBrowserConnection(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func getCandidateActivePortPaths() []string {
	var paths []string
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}

	switch runtime.GOOS {
	case "windows":
		localAppData := os.Getenv("LocalAppData")
		if localAppData == "" {
			localAppData = filepath.Join(home, "AppData", "Local")
		}
		paths = []string{
			filepath.Join(localAppData, "Microsoft", "Edge", "User Data", "DevToolsActivePort"),
			filepath.Join(localAppData, "Google", "Chrome", "User Data", "DevToolsActivePort"),
			filepath.Join(localAppData, "BraveSoftware", "Brave-Browser", "User Data", "DevToolsActivePort"),
			filepath.Join(localAppData, "Chromium", "User Data", "DevToolsActivePort"),
		}
	case "darwin":
		paths = []string{
			filepath.Join(home, "Library", "Application Support", "Microsoft Edge", "DevToolsActivePort"),
			filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "DevToolsActivePort"),
			filepath.Join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser", "DevToolsActivePort"),
			filepath.Join(home, "Library", "Application Support", "Chromium", "DevToolsActivePort"),
		}
	default: // Linux
		configDir, err := os.UserConfigDir()
		if err != nil {
			configDir = filepath.Join(home, ".config")
		}
		paths = []string{
			filepath.Join(configDir, "microsoft-edge", "DevToolsActivePort"),
			filepath.Join(configDir, "google-chrome", "DevToolsActivePort"),
			filepath.Join(configDir, "BraveSoftware", "Brave-Browser", "DevToolsActivePort"),
			filepath.Join(configDir, "BraveSoftware", "Brave-Origin", "DevToolsActivePort"),
			filepath.Join(configDir, "chromium", "DevToolsActivePort"),
		}
	}
	return paths
}

func getWebSocketURLFromDevToolsActivePortFiles(candidates []string, port int) (string, bool) {
	for _, p := range candidates {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(content), "\r", ""), "\n")
		if len(lines) < 2 {
			continue
		}

		filePortStr := strings.TrimSpace(lines[0])
		filePort, err := strconv.Atoi(filePortStr)
		if err != nil || filePort != port {
			continue
		}

		path := strings.TrimSpace(lines[1])
		if path == "" {
			continue
		}

		return fmt.Sprintf("ws://127.0.0.1:%d%s", port, path), true
	}

	return "", false
}

func getBrowserWebSocketURL(port int) (string, error) {
	var probeErrors []string

	// Try standard endpoint first
	client := &http.Client{Timeout: 1 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/version", port))
	if err != nil {
		probeErrors = append(probeErrors, fmt.Sprintf("/json/version request failed: %v", err))
	} else {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var data struct {
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&data); err == nil && data.WebSocketDebuggerURL != "" {
				return data.WebSocketDebuggerURL, nil
			} else if err != nil {
				probeErrors = append(probeErrors, fmt.Sprintf("/json/version decode failed: %v", err))
			} else {
				probeErrors = append(probeErrors, "/json/version response did not include webSocketDebuggerUrl")
			}
		} else {
			probeErrors = append(probeErrors, fmt.Sprintf("/json/version returned HTTP %d", resp.StatusCode))
		}
	}

	// Fallback: search for DevToolsActivePort files
	if wsURL, ok := getWebSocketURLFromDevToolsActivePortFiles(getCandidateActivePortPaths(), port); ok {
		return wsURL, nil
	}

	return "", fmt.Errorf("could not resolve browser WebSocket debugger URL on 127.0.0.1:%d (%s)", port, strings.Join(probeErrors, "; "))
}
