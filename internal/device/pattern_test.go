package device

import "testing"

func TestPatterns(t *testing.T) {
	for _, p := range []string{"*.chatgpt.com:443", "api.openai.com:443", "1.1.1.1:443"} {
		if !ValidPattern(p) {
			t.Error(p)
		}
	}
	for _, p := range []string{"*.*.com:443", "*openai.com:443", "*.127.0.0.1:443", "*.1.2:443", "*:443", "*.bad.:443", "*.openai.com:0", "*.openai.com:443/"} {
		if ValidPattern(p) {
			t.Error(p)
		}
	}
}
