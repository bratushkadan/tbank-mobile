package tbank

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testSSO struct {
	http.RoundTripper
	host string
}

func (s testSSO) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "id.tbank.ru" || req.Method != "POST" {
		return nil, errors.New("bad origin")
	}
	req = req.Clone(req.Context())
	req.URL.Host = s.host
	return s.RoundTripper.RoundTrip(req)
}

func mockAuth(t *testing.T, handler http.HandlerFunc) *Authorization {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	a, err := NewAuthorization(RootPEM, func(kind string) (string, error) {
		return map[string]string{"phone": "+7 (999) 123-45-67", "totp": "123456", "password": "fake-password", "otp": "654321"}[kind], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	a.client.Transport = testSSO{srv.Client().Transport, strings.TrimPrefix(srv.URL, "https://")}
	return a
}

func TestLoginAndRotation(t *testing.T) {
	var challenge string
	a := mockAuth(t, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		switch r.URL.Path {
		case "/auth/authorize":
			challenge = r.PostForm.Get("code_challenge")
			http.SetCookie(w, &http.Cookie{Name: "conversation", Value: "test", Secure: true, Path: "/"})
			fmt.Fprint(w, `{"step":"entry","cid":"one"}`)
		case "/auth/step":
			if _, err := r.Cookie("conversation"); err != nil {
				t.Error("cookie lost")
			}
			switch r.PostForm.Get("step") {
			case "phone":
				if r.PostForm.Get("phone") != "+79991234567" {
					t.Error("bad phone")
				}
				fmt.Fprint(w, `{"step":"totp","cid":"two"}`)
			case "totp":
				if r.URL.Query().Get("cid") != "two" || r.PostForm.Encode() != "step=totp&totpCode=123456" {
					t.Error("bad TOTP")
				}
				fmt.Fprint(w, `{"step":"password","cid":"three"}`)
			case "password":
				fmt.Fprint(w, `{"code":"fake-code","isAuthorizationFinished":true}`)
			default:
				t.Error("bad step")
			}
		case "/auth/token":
			if r.PostForm.Get("grant_type") == "refresh_token" {
				if r.PostForm.Get("refresh_token") != "first" {
					t.Error("bad refresh")
				}
				fmt.Fprint(w, `{"access_token":"new","refresh_token":"second","expires_in":"3600"}`)
				return
			}
			digest := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(digest[:]) != challenge || r.PostForm.Get("code") != "fake-code" {
				t.Error("PKCE mismatch")
			}
			fmt.Fprint(w, `{"access_token":"initial","refresh_token":"first","expires_in":3600}`)
		default:
			t.Error("bad path")
		}
	})
	ctx := context.Background()
	first, err := a.Exchange(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.prompt = nil
	next, err := a.Exchange(ctx, &first)
	if err != nil || next.Refresh != "second" || next.Access != "new" || time.Until(next.Expires) < time.Minute {
		t.Fatal("rotation", err)
	}
}

func TestLoginErrors(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"step":"totp","cid":"x"}`, "AUTH_REPEATED_STEP stage=totp"},
		{`{"step":"selfie","cid":"x"}`, "AUTH_SELFIE_REQUIRED"},
		{`{"step":"private","cid":"x"}`, "AUTH_UNSUPPORTED_STEP"},
		{`{"error":"private","message":"sensitive"}`, "AUTH_REJECTED stage=totp HTTP=200"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			a := mockAuth(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/auth/authorize" {
					fmt.Fprint(w, `{"step":"totp","cid":"x"}`)
					return
				}
				fmt.Fprint(w, tc.body)
			})
			_, err := a.Exchange(context.Background(), nil)
			if err == nil || err.Error() != tc.want {
				t.Fatal("unexpected diagnosis", err)
			}
		})
	}
}
func TestLoginSendsDeviceFingerprint(t *testing.T) {
	const wantUA = "Pixel 7/android: 7.32.1/TCSMB/google/panther/panther:14/UP1A.231105.003/11010452:user/release-keys"
	var fingerprint, authDeviceID string
	a := mockAuth(t, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		if r.Header.Get("User-Agent") != wantUA || r.Header.Get("X-Client-Info") != "/android/7.32.1-12278" {
			t.Error("unexpected device headers")
		}
		switch r.URL.Path {
		case "/auth/authorize":
			authDeviceID = r.PostForm.Get("device_id")
			fmt.Fprint(w, `{"step":"entry","cid":"cid-1","collectFingerprint":true}`)
		case "/auth/step":
			switch r.PostForm.Get("step") {
			case "phone":
				if r.URL.Query().Get("cid") != "cid-1" {
					t.Error("bad cid")
				}
				fingerprint = r.PostForm.Get("fingerprint")
				fmt.Fprint(w, `{"step":"totp","cid":"cid-2","token":"challenge"}`)
			case "totp":
				if r.PostForm.Encode() != "step=totp&token=challenge&totpCode=123456" {
					t.Error("bad TOTP")
				}
				fmt.Fprint(w, `{"code":"fake-code","isAuthorizationFinished":true}`)
			default:
				t.Error("bad step")
			}
		case "/auth/token":
			fmt.Fprint(w, `{"access_token":"initial","refresh_token":"first","expires_in":3600}`)
		default:
			t.Error("bad path")
		}
	})
	creds, err := a.Exchange(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint == "" {
		t.Fatal("missing fingerprint")
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(fingerprint), &payload); err != nil {
		t.Fatal(err)
	}
	var id identity
	if err := json.Unmarshal(creds.Identity, &id); err != nil {
		t.Fatal(err)
	}
	if len(payload) != 64 || payload["userAgent"] != wantUA || payload["tDeviceId"] != authDeviceID || payload["mobileDeviceId"] != id.DeviceID || payload["identifierForVendor"] != id.StableID {
		t.Fatal("unexpected fingerprint payload")
	}
	if payload["ssoData"] != computeSSOData("cid-1", clientID, id.TinkoffDeviceID) {
		t.Fatal("bad ssoData")
	}
	if !strings.Contains(fingerprint, `"mobileDeviceModel":"Pixel 7"`) || strings.Contains(fingerprint, "\n") {
		t.Fatal("unexpected fingerprint JSON")
	}
}

func TestRefreshFailures(t *testing.T) {
	for _, status := range []int{401, 429, 503} {
		a := mockAuth(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); fmt.Fprint(w, "private") })
		old := fixture("a")
		old.Identity = []byte(`{"tinkoff_device_id":"device","stable_id":"id"}`)
		_, err := a.Exchange(context.Background(), &old)
		if err == nil || errors.Is(err, ErrLogin) != (status == 401) || strings.Contains(err.Error(), "private") {
			t.Fatal(err)
		}
	}
}
