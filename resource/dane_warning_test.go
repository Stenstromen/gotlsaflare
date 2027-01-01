package resource

import (
	"bytes"
	"strings"
	"testing"
)

func TestWarnDaneTA(t *testing.T) {
	tests := []struct {
		name       string
		withDaneEE bool
		selector   int
		wantSubstr []string
		omitSubstr []string
	}{
		{
			name:       "dane-ta only with default cert selector",
			withDaneEE: false,
			selector:   0,
			wantSubstr: []string{
				"DANE-TA(2) is discouraged",
				"DANE-EE(3) is recommended",
				"RFC 7672",
				"Revocation",
				"last certificate in the provided chain",
			},
			omitSubstr: []string{
				"Publishing both DANE-EE(3) and DANE-TA(2)",
				"SPKI(1)",
			},
		},
		{
			name:       "dane-ta combined with dane-ee",
			withDaneEE: true,
			selector:   0,
			wantSubstr: []string{
				"DANE-TA(2) is discouraged",
				"Publishing both DANE-EE(3) and DANE-TA(2)",
			},
			omitSubstr: []string{
				"SPKI(1)",
			},
		},
		{
			name:       "dane-ta with spki selector",
			withDaneEE: false,
			selector:   1,
			wantSubstr: []string{
				"DANE-TA(2) is discouraged",
				"SPKI(1)",
			},
			omitSubstr: []string{
				"Publishing both DANE-EE(3) and DANE-TA(2)",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			warnDaneTA(&buf, tt.withDaneEE, tt.selector)
			out := buf.String()
			for _, sub := range tt.wantSubstr {
				if !strings.Contains(out, sub) {
					t.Errorf("warnDaneTA() output missing %q:\n%s", sub, out)
				}
			}
			for _, sub := range tt.omitSubstr {
				if strings.Contains(out, sub) {
					t.Errorf("warnDaneTA() output unexpectedly contained %q:\n%s", sub, out)
				}
			}
		})
	}
}

func TestWarnDaneTA_NilWriter(t *testing.T) {
	warnDaneTA(nil, true, 1)
}
