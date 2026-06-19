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
