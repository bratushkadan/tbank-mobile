package tbank

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fixture(s string) Credentials {
	now := time.Now().UTC()
	return Credentials{Session: Session{Access: "access" + s, Expires: now.Add(time.Hour)}, Refresh: "refresh" + s, Issued: now, Identity: json.RawMessage(`{"test":true}`)}
}
func TestCache(t *testing.T) {
	ctx := context.Background()
	var calls atomic.Int32
	c := Cache{Dir: filepath.Join(t.TempDir(), "state"), Exchange: func(_ context.Context, old *Credentials) (Credentials, error) {
		n := calls.Add(1)
		if n == 1 && old != nil || n == 2 && (old == nil || old.Refresh != "refresh1") {
			return Credentials{}, errors.New("bad rotation")
		}
		return fixture(fmt.Sprint(n)), nil
	}}
	if _, err := c.Source(ctx, ""); !errors.Is(err, ErrLogin) {
		t.Fatal(err)
	}
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(c.Dir, "session.json")
	for file, perm := range map[string]os.FileMode{c.Dir: 0700, path: 0600} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != perm {
			t.Fatal("permissions")
		}
	}
	if s, err := c.Source(ctx, ""); err != nil || s.Access != "access1" {
		t.Fatal("cache miss", err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := c.Source(ctx, "access1")
			if err != nil || s.Access != "access2" {
				t.Error("wrong refresh", err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 2 {
		t.Fatal("duplicate refresh")
	}
	c.Exchange = func(_ context.Context, old *Credentials) (Credentials, error) {
		if old.Refresh != "refresh2" {
			t.Fatal("lost rotation")
		}
		return Credentials{}, errors.New("offline")
	}
	if _, err := c.Source(ctx, "access2"); err == nil {
		t.Fatal("ignored network error")
	}
	if s, err := c.Source(ctx, ""); err != nil || s.Access != "access2" {
		t.Fatal("lost session")
	}
}
func TestRead(t *testing.T) {
	ctx := context.Background()
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.URL.Query().Has("access_token") {
			t.Error("bad request")
		}
		if calls == 1 || r.URL.Query().Get("accounts") == "reject" {
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Authorization") != "Bearer access2" {
			t.Error("stale authorization")
		}
		switch r.URL.Path {
		case "/v1/accounts_light":
			fmt.Fprint(w, `{"resultCode":"OK","payload":[{"id":"test","accountType":"Current"}]}`)
		case "/v1/operations":
			if r.URL.Query().Get("start") != "2026-12-01T21:00:00.000Z" {
				t.Error("UTC conversion")
			}
			fmt.Fprint(w, `{"resultCode":"OK","payload":[{"id":"op","account":"test","operationTime":{"milliseconds":1},"amount":{"value":12.30,"currency":{"code":840}},"accountAmount":{"value":"123.00","currency":{"code":643}},"analytics":{"status":"Excluded"},"loyaltyBonusSummary":{"amount":2},"loyaltyUnits":{"type":"Currency","currency":{"code":643,"name":"RUB"}},"categoryInfo":{"bankCategory":{"name":"Кафе"},"userCategory":{"name":"Обеды"}},"analyticsStatus":"NotSpecified","isInner":true}]}`)
		default:
			t.Error("wrong path")
		}
	}))
	defer server.Close()
	root, err := os.ReadFile("russian-trusted-root-ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(func(ctx context.Context, rejected string) (Session, error) {
		if rejected == "" {
			return fixture("1").Session, nil
		}
		if rejected == "access1" {
			return fixture("2").Session, nil
		}
		return fixture("3").Session, nil
	}, root)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = route{server.Client().Transport, strings.TrimPrefix(server.URL, "https://")}
	c.interval = 0
	defer c.Close()
	accounts, err := c.Accounts(ctx, false)
	if err != nil || len(accounts) != 1 || calls != 2 {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 2, 0, 0, 0, 0, time.FixedZone("MSK", 10800))
	ops, err := c.Operations(ctx, "test", start, start.Add(time.Hour))
	if err != nil || len(ops) != 1 || !ops[0].IsConversion() || !ops[0].IsInner || ops[0].Analytics == nil || ops[0].Analytics.Status != "Excluded" || ops[0].Amount.Value.String() != "12.30" {
		t.Fatal("operation parse", err)
	}
	if info := ops[0].CategoryInfo; info.BankCategory == nil || info.BankCategory.Name != "Кафе" || info.UserCategory == nil || info.UserCategory.Name != "Обеды" {
		t.Fatal("category info parse")
	}
	if ops[0].LoyaltyBonusSummary == nil || ops[0].LoyaltyBonusSummary.Amount.String() != "2" || ops[0].LoyaltyUnits == nil || ops[0].LoyaltyUnits.Currency.Name != "RUB" {
		t.Fatal("loyalty summary parse")
	}
	if _, err = c.Operations(ctx, "reject", start, start); err == nil || calls != 5 || strings.Contains(err.Error(), "reject") {
		t.Fatal("401 handling")
	}
}

type route struct {
	http.RoundTripper
	host string
}

func (r route) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "api.tbank.ru" {
		return nil, errors.New("unexpected origin")
	}
	req = req.Clone(req.Context())
	req.URL.Host = r.host
	return r.RoundTripper.RoundTrip(req)
}
