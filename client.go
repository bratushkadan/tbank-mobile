// Package tbank provides read-only account and operation queries.
package tbank

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Session contains only short-lived request credentials. The source owns refresh tokens.
type Session struct {
	Access     string    `json:"access"`
	Expires    time.Time `json:"expires"`
	UserAgent  string    `json:"user_agent"`
	ClientInfo string    `json:"client_info"`
}

func (Session) String() string   { return "[session]" }
func (Session) GoString() string { return "[session]" }

// Source returns a usable session. If rejected is nonempty, refresh only if
// that access token is still current, even across concurrent processes.
type Source func(ctx context.Context, rejected string) (Session, error)

type Client struct {
	source   Source
	http     *http.Client
	mu       sync.Mutex
	session  Session
	next     time.Time
	interval time.Duration
}

//go:embed russian-trusted-root-ca.pem
var RootPEM []byte

func New(source Source, rootPEM []byte) (*Client, error) {
	h, err := newHTTP(rootPEM)
	if err != nil {
		return nil, err
	}
	return &Client{source: source, interval: time.Second, http: h}, nil
}

func newHTTP(rootPEM []byte) (*http.Client, error) {
	block, _ := pem.Decode(rootPEM)
	if block == nil || fmt.Sprintf("%x", sha256.Sum256(block.Bytes)) != "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31" {
		return nil, errors.New("неверный сертификат Russian Trusted Root CA")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	return &http.Client{
		Timeout: 60 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) prepare(ctx context.Context, rejected string) (Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if delay := time.Until(c.next); delay > 0 {
		select {
		case <-ctx.Done():
			return Session{}, ctx.Err()
		case <-time.After(delay):
		}
	}
	if c.session.Access == "" || c.session.Access == rejected || time.Until(c.session.Expires) <= time.Minute {
		s, err := c.source(ctx, rejected)
		if err != nil {
			return Session{}, err
		}
		if s.Access == "" || s.Access == rejected || !s.Expires.After(time.Now()) {
			return Session{}, errors.New("нужна новая сессия")
		}
		c.session = s
	}
	c.next = time.Now().Add(c.interval)
	return c.session, nil
}

func (c *Client) get(ctx context.Context, path string, q url.Values, dst any) error {
	var rejected string
	for {
		s, err := c.prepare(ctx, rejected)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, "GET", "https://api.tbank.ru/v1/"+path+"?"+q.Encode(), nil)
		if err != nil {
			return errors.New("не удалось собрать запрос")
		}
		req.Header.Set("Authorization", "Bearer "+s.Access)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
		req.Header.Set("X-MB-Authorized", "true")
		req.Header.Set("User-Agent", s.UserAgent)
		req.Header.Set("X-Client-Info", s.ClientInfo)
		resp, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("ошибка соединения с банком")
		}
		if resp.StatusCode == 401 && rejected == "" {
			resp.Body.Close()
			rejected = s.Access
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
		}
		var envelope struct {
			ResultCode string
			Payload    json.RawMessage
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if err != nil || json.Unmarshal(data, &envelope) != nil || envelope.ResultCode != "OK" || len(envelope.Payload) == 0 || envelope.Payload[0] != '[' || json.Unmarshal(envelope.Payload, dst) != nil {
			return fmt.Errorf("%s: неожиданный ответ банка", path)
		}
		return nil
	}
}

type Currency struct {
	Code json.Number `json:"code"`
	Name string      `json:"name"`
}
type Money struct {
	Value    json.Number `json:"value"`
	Currency Currency    `json:"currency"`
}
type Name struct {
	Name string `json:"name"`
}
type Account struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"accountType"`
	Currency    *Currency `json:"currency,omitempty"`
	Balance     *Money    `json:"moneyAmount,omitempty"`
	CreditLimit *Money    `json:"creditLimit,omitempty"`
	Hidden      bool      `json:"hidden"`
	Shared      bool      `json:"sharedByMeFlag"`
}
type Analytics struct {
	Status string `json:"status"`
}

type LoyaltySummary struct {
	Amount json.Number `json:"amount"`
}

type LoyaltyUnits struct {
	Type     string    `json:"type"`
	Currency *Currency `json:"currency,omitempty"`
}

type Operation struct {
	Analytics *Analytics `json:"analytics,omitempty"`
	ID        string     `json:"id"`
	Account   string     `json:"account"`
	Time      struct {
		Milliseconds int64 `json:"milliseconds"`
	} `json:"operationTime"`
	Type          string      `json:"type"`
	Status        string      `json:"status"`
	Group         string      `json:"group"`
	Amount        Money       `json:"amount"`
	AccountAmount Money       `json:"accountAmount"`
	Description   string      `json:"description"`
	Brand         *Name       `json:"brand,omitempty"`
	MCC           json.Number `json:"mcc,omitempty"`
	Category      *Name       `json:"spendingCategory,omitempty"`
	CategoryInfo  struct {
		BankCategory *Name `json:"bankCategory,omitempty"`
		UserCategory *Name `json:"userCategory,omitempty"`
	} `json:"categoryInfo"`
	LoyaltyBonusSummary *LoyaltySummary `json:"loyaltyBonusSummary,omitempty"`
	LoyaltyUnits        *LoyaltyUnits   `json:"loyaltyUnits,omitempty"`
	Cashback            *Money          `json:"cashbackAmount,omitempty"`
	IsInner             bool            `json:"isInner"`
}

func (op Operation) IsConversion() bool {
	return op.Amount.Currency.Code != op.AccountAmount.Currency.Code
}

func (c *Client) Accounts(ctx context.Context, digitalRuble bool) ([]Account, error) {
	var out []Account
	err := c.get(ctx, "accounts_light", url.Values{"withDigitalRub": {strconv.FormatBool(digitalRuble)}}, &out)
	if err != nil {
		return nil, err
	}
	for _, a := range out {
		if a.ID == "" {
			return nil, errors.New("счёт без идентификатора")
		}
	}
	return out, nil
}
func (c *Client) Operations(ctx context.Context, account string, start, end time.Time) ([]Operation, error) {
	if account == "" || start.IsZero() || end.Before(start) {
		return nil, errors.New("проверьте счёт и диапазон")
	}
	const layout = "2006-01-02T15:04:05.000Z"
	q := url.Values{"accounts": {account}, "start": {start.UTC().Format(layout)}, "end": {end.UTC().Format(layout)}}
	var out []Operation
	if err := c.get(ctx, "operations", q, &out); err != nil {
		return nil, err
	}
	for _, op := range out {
		if op.ID == "" || op.Time.Milliseconds == 0 || op.Amount.Value == "" || op.AccountAmount.Value == "" || op.Account != "" && op.Account != account {
			return nil, errors.New("некорректные данные операции")
		}
	}
	return out, nil
}
