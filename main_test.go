package main

import (
	"reflect"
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
				"saml-username":    "john@example.com",
				"prelogin-cookie":  "cookie123",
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
		authGroup           string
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
			authGroup:           "",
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
			name:                "with authgroup and useragent",
			samlUsername:        "user1",
			ocos:                "win",
			urlpath:             "gateway:prelogin-cookie",
			allowInsecureCrypto: true,
			userAgent:           "PAN UA",
			certFile:            "",
			keyFile:             "",
			noProxy:             true,
			authGroup:           "PDXC Split Tunnel",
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
				"--authgroup",
				"PDXC Split Tunnel",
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
				test.authGroup,
				test.openconnectExtra,
				test.finalServer,
			)
			if !reflect.DeepEqual(result, test.expected) {
				t.Errorf("buildOpenconnectArgs() = %v; expected %v", result, test.expected)
			}
		})
	}
}

