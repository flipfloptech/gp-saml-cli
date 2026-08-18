package main

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestFindHTMLComments(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{
			input:    "<html><body><!-- hello -->abc<!--world--></body></html>",
			expected: []string{" hello ", "world"},
		},
		{
			input:    "no comments here",
			expected: nil,
		},
	}

	for _, test := range tests {
		result := findHTMLComments(test.input)
		if !reflect.DeepEqual(result, test.expected) {
			t.Errorf("findHTMLComments(%q) = %v; expected %v", test.input, result, test.expected)
		}
	}
}

func TestParseSAMLTagsFromComment(t *testing.T) {
	tests := []struct {
		comment  string
		expected map[string]string
	}{
		{
			comment: `
				<saml-username>john@example.com</saml-username>
				<prelogin-cookie>cookie123</prelogin-cookie>
			`,
			expected: map[string]string{
				"saml-username":   "john@example.com",
				"prelogin-cookie": "cookie123",
			},
		},
		{
			comment:  "not xml",
			expected: map[string]string{},
		},
	}

	for _, test := range tests {
		result := parseSAMLTagsFromComment(test.comment)
		if !reflect.DeepEqual(result, test.expected) {
			t.Errorf("parseSAMLTagsFromComment(%q) = %v; expected %v", test.comment, result, test.expected)
		}
	}
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{input: "safe-string", expected: "safe-string"},
		{input: "needs'quote", expected: "'needs'\\''quote'"},
		{input: "with spaces", expected: "'with spaces'"},
		{input: "", expected: "''"},
	}

	for _, test := range tests {
		result := shellQuote(test.input)
		if result != test.expected {
			t.Errorf("shellQuote(%q) = %q; expected %q", test.input, result, test.expected)
		}
	}
}

func TestBuildOpenconnectArgs(t *testing.T) {
	tests := []struct {
		name                string
		samlUsername        string
		ocos                string
		urlpath             string
		allowInsecureCrypto bool
		userAgent           string
		certFile            string
		keyFile             string
		noProxy             bool
		openconnectExtra    []string
		finalServer         string
		expected            []string
	}{
		{
			name:                "basic",
			samlUsername:        "user1",
			ocos:                "win",
			urlpath:             "gateway:prelogin-cookie",
			allowInsecureCrypto: false,
			userAgent:           "",
			certFile:            "",
			keyFile:             "",
			noProxy:             false,
			openconnectExtra:    nil,
			finalServer:         "vpn.example.com",
			expected: []string{
				"--protocol=gp",
				"--user=user1",
				"--os=win",
				"--usergroup=gateway:prelogin-cookie",
				"--passwd-on-stdin",
				"vpn.example.com",
			},
		},
		{
			name:                "with useragent and extra flags",
			samlUsername:        "user1",
			ocos:                "win",
			urlpath:             "gateway:prelogin-cookie",
			allowInsecureCrypto: true,
			userAgent:           "PAN UA",
			certFile:            "",
			keyFile:             "",
			noProxy:             true,
			openconnectExtra:    []string{"--juniper"},
			finalServer:         "vpn.example.com",
			expected: []string{
				"--no-proxy",
				"--useragent=PAN UA",
				"--allow-insecure-crypto",
				"--protocol=gp",
				"--user=user1",
				"--os=win",
				"--usergroup=gateway:prelogin-cookie",
				"--passwd-on-stdin",
				"--juniper",
				"vpn.example.com",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := buildOpenconnectArgs(
				test.samlUsername,
				test.ocos,
				test.urlpath,
				test.allowInsecureCrypto,
				test.userAgent,
				test.certFile,
				test.keyFile,
				test.noProxy,
				test.openconnectExtra,
				test.finalServer,
			)
			if !reflect.DeepEqual(result, test.expected) {
				t.Errorf("buildOpenconnectArgs() = %v; expected %v", result, test.expected)
			}
		})
	}
}

func TestGetWebSocketURLFromDevToolsActivePortFiles(t *testing.T) {
	dir := t.TempDir()
	portFile := filepath.Join(dir, "DevToolsActivePort")
	if err := os.WriteFile(portFile, []byte("9222\n/devtools/browser/test-id\n"), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	wsURL, ok := getWebSocketURLFromDevToolsActivePortFiles([]string{portFile}, 9222)
	if !ok {
		t.Fatal("getWebSocketURLFromDevToolsActivePortFiles() did not find matching file")
	}

	const want = "ws://127.0.0.1:9222/devtools/browser/test-id"
	if wsURL != want {
		t.Fatalf("getWebSocketURLFromDevToolsActivePortFiles() = %q; expected %q", wsURL, want)
	}
}

func TestGetWebSocketURLFromDevToolsActivePortFilesIgnoresMismatchedPort(t *testing.T) {
	dir := t.TempDir()
	portFile := filepath.Join(dir, "DevToolsActivePort")
	if err := os.WriteFile(portFile, []byte("9333\n/devtools/browser/test-id\n"), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	wsURL, ok := getWebSocketURLFromDevToolsActivePortFiles([]string{portFile}, 9222)
	if ok {
		t.Fatalf("getWebSocketURLFromDevToolsActivePortFiles() unexpectedly returned %q", wsURL)
	}
}

func TestGetCandidateActivePortPathsLinuxIncludesBraveOrigin(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-specific DevToolsActivePort path")
	}

	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatalf("UserConfigDir() error = %v", err)
	}

	want := filepath.Join(configDir, "BraveSoftware", "Brave-Origin", "DevToolsActivePort")
	for _, candidate := range getCandidateActivePortPaths() {
		if candidate == want {
			return
		}
	}

	t.Fatalf("getCandidateActivePortPaths() did not include %q", want)
}

func TestParsePortalGateways(t *testing.T) {
	input := []byte(`
		<policy>
			<user-email>user@example.com</user-email>
			<gateways>
				<external>
					<list>
						<entry name="gw2.example.com">
							<description>Beta</description>
						</entry>
						<entry name="gw1.example.com">
							<description>Alpha</description>
						</entry>
					</list>
				</external>
			</gateways>
			<gateways6>
				<external>
					<list>
						<entry name="gw2.example.com">
							<description>Beta</description>
						</entry>
					</list>
				</external>
			</gateways6>
		</policy>
	`)

	gateways, userEmail, err := parsePortalGateways(input)
	if err != nil {
		t.Fatalf("parsePortalGateways() error = %v", err)
	}

	if userEmail != "user@example.com" {
		t.Fatalf("parsePortalGateways() userEmail = %q; expected %q", userEmail, "user@example.com")
	}

	want := []PortalGateway{
		{Host: "gw1.example.com", Description: "Alpha"},
		{Host: "gw2.example.com", Description: "Beta"},
	}
	if !reflect.DeepEqual(gateways, want) {
		t.Fatalf("parsePortalGateways() = %#v; expected %#v", gateways, want)
	}
}

func TestParsePortalGatewaysRejectsUnexpectedRoot(t *testing.T) {
	_, _, err := parsePortalGateways([]byte(`<html></html>`))
	if err == nil {
		t.Fatal("parsePortalGateways() unexpectedly succeeded")
	}
}

func TestFormatPortalGatewayList(t *testing.T) {
	output := formatPortalGatewayList([]PortalGateway{
		{Host: "gw1.example.com", Description: "Alpha"},
		{Host: "gw2.example.com"},
	})

	for _, want := range []string{
		"Portal mode discovered these gateways:",
		"Alpha => gw1.example.com",
		"gw2.example.com",
		"Reconnect in the default gateway mode",
		"gp-saml-cli gw1.example.com",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("formatPortalGatewayList() output missing %q in %q", want, output)
		}
	}
}
