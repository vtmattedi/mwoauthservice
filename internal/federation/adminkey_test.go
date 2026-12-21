package federation

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var testKey = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

func TestParseAdminKey(t *testing.T) {
	for _, spelling := range []string{testKey, testKey + "=", `"` + testKey + `="`, " " + testKey + " "} {
		if key, err := ParseAdminKey(spelling); err != nil || key != testKey {
			t.Errorf("%q: got %q, %v", spelling, key, err)
		}
	}
	for _, bad := range []string{"change-me", testKey[:42], testKey + "A", strings.Repeat("!", 43)} {
		if _, err := ParseAdminKey(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestMatchesAdminKey(t *testing.T) {
	check := func(want bool, values ...string) {
		r := httptest.NewRequest("GET", "/", nil)
		for _, v := range values {
			r.Header.Add("Authorization", v)
		}
		if got := MatchesAdminKey(r, testKey); got != want {
			t.Errorf("%v: got %v", values, got)
		}
	}
	check(true, "Bearer "+testKey)
	check(false)
	check(false, testKey)
	check(false, "Bearer wrong")
	check(false, "Bearer "+testKey, "Bearer "+testKey)
	if MatchesAdminKey(httptest.NewRequest("GET", "/", nil), "") {
		t.Error("an empty key must match nothing")
	}
}

func TestOperatorFrom(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set(OperatorHeader, "usr_1")
	if got := OperatorFrom(r); got != "web-admin:usr_1" {
		t.Errorf("got %q", got)
	}
	r.Header.Set(OperatorHeader, "not a name")
	if got := OperatorFrom(r); got != "web-admin:unknown" {
		t.Errorf("got %q", got)
	}
}

func TestRequireLetsTheWebAdminKeyIn(t *testing.T) {
	a, _ := NewAuthenticator(ModeLocal, "", nil)
	a.WithAdminKey(testKey)
	var seen Principal
	handler := a.Require("any.scope", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = Current(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	call := func(authorization string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set(OperatorHeader, "usr_1")
		if authorization != "" {
			r.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if code := call("Bearer " + testKey); code != http.StatusOK || seen.Source != SourceWebAdmin ||
		seen.IdentitySubject == nil || *seen.IdentitySubject != "web-admin:usr_1" {
		t.Fatalf("got %d %+v", code, seen)
	}
	if code := call("Bearer wrong"); code != http.StatusUnauthorized {
		t.Errorf("a wrong key in local mode: got %d", code)
	}
	if code := call(""); code != http.StatusTeapot {
		t.Errorf("no header still reaches the session path: got %d", code)
	}
}
