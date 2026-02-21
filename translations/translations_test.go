package translations

import "testing"

func TestTFormatsEnglish(t *testing.T) {
	SetLocale("en")

	got := T("server.listening", ":2222")
	want := "honeypot listening on :2222"
	if got != want {
		t.Errorf("T(server.listening) = %q, want %q", got, want)
	}
}

func TestTMultipleArgs(t *testing.T) {
	SetLocale("en")

	got := T("server.login_accepted", "192.168.1.1:22", "root")
	want := "login accepted from 192.168.1.1:22 (user=root)"
	if got != want {
		t.Errorf("T(server.login_accepted) = %q, want %q", got, want)
	}
}

func TestTUnknownKeyReturnsFallback(t *testing.T) {
	got := T("nonexistent.key")
	if got != "nonexistent.key" {
		t.Errorf("T(unknown key) = %q, want %q", got, "nonexistent.key")
	}
}

func TestAllEnglishKeysNonEmpty(t *testing.T) {
	for key, val := range en {
		if val == "" {
			t.Errorf("English catalog key %q has empty value", key)
		}
	}
}

func TestSetLocaleUnsupportedFallsBackToEnglish(t *testing.T) {
	SetLocale("zz")

	got := T("hostkey.written", "/tmp/key")
	want := "wrote new host key to /tmp/key"
	if got != want {
		t.Errorf("after SetLocale(zz), T() = %q, want %q", got, want)
	}
}
