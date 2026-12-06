package permissions

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xyproto/cookie/v2"
)

func TestSetUserCookie(t *testing.T) {
	const secret = "testsecret"
	for _, secure := range []bool{false, true} {
		w := httptest.NewRecorder()
		if err := setUserCookie(w, "alice", 3600, secret, secure); err != nil {
			t.Fatal(err)
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("got %d cookies, want 1", len(cookies))
		}
		c := cookies[0]
		if c.Name != "user" || c.Path != "/" || !c.HttpOnly || c.Secure != secure || c.SameSite != http.SameSiteLaxMode {
			t.Errorf("unexpected cookie attributes: %s", w.Header().Get("Set-Cookie"))
		}
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(c)
		if username, ok := cookie.SecureCookie(req, "user", secret); !ok || username != "alice" {
			t.Errorf("SecureCookie = %q, %v", username, ok)
		}
		if _, ok := cookie.SecureCookie(req, "user", "othersecret"); ok {
			t.Error("cookie validated with the wrong secret")
		}
	}
	if err := setUserCookie(httptest.NewRecorder(), "alice", 3600, "", false); err == nil {
		t.Error("expected an error for an empty cookie secret")
	}
}

func TestRandomValues(t *testing.T) {
	if newCookieSecret() == newCookieSecret() {
		t.Error("two cookie secrets are equal")
	}
	seen := make(map[string]bool)
	for range 1000 {
		code := newConfirmationCode(20)
		if len(code) != 20 || seen[code] {
			t.Fatalf("bad or repeated confirmation code %q", code)
		}
		for _, r := range code {
			if r < 'a' || r > 'z' {
				t.Fatalf("unexpected character in %q", code)
			}
		}
		seen[code] = true
	}
}
