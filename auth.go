package tbank

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Prompt runs only for an explicit interactive login. It must not log answers.
type Prompt func(kind string) (string, error)

// Impl manages interactive login and non-interactive session renewal.
type Impl struct {
	client *http.Client
	prompt Prompt
}

// Authorization preserves the original public API.
type Authorization = Impl

func NewAuthorization(rootPEM []byte, prompt Prompt) (*Authorization, error) {
	return NewImpl(rootPEM, prompt)
}

// NewImpl creates the session exchange implementation for a client.
func NewImpl(rootPEM []byte, prompt Prompt) (*Impl, error) {
	client, err := newHTTP(rootPEM)
	if err != nil {
		return nil, err
	}
	return &Impl{client: client, prompt: prompt}, nil
}

func (a *Impl) Close() { a.client.CloseIdleConnections() }

type identity struct {
	DeviceID         string `json:"device_id"`
	TinkoffDeviceID  string `json:"tinkoff_device_id"`
	StableID         string `json:"stable_id"`
	OldDeviceID      string `json:"old_device_id"`
	DeviceModel      string `json:"device_model"`
	BuildFingerprint string `json:"build_fingerprint"`
}

func (id *identity) normalize() {
	if id.DeviceID == "" {
		id.DeviceID = id.TinkoffDeviceID
	}
	if id.OldDeviceID == "" {
		id.OldDeviceID = id.DeviceID
	}
	if id.DeviceModel == "" {
		id.DeviceModel = pixel7PantherA14.model
	}
	if id.BuildFingerprint == "" {
		id.BuildFingerprint = pixel7PantherA14.fingerprint
	}
}

func uuid() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&15 | 64
	id[8] = id[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

const (
	authBase    = "https://id.tbank.ru/auth/"
	clientID    = "tinkoff-mb-app"
	redirectURI = "mobile://"
	version     = "18.1.3-hotfix"
)

type reply struct {
	Step               string
	Action             string
	CID                string
	Token              string
	Code               string
	CollectFingerprint bool
	Finished           *bool `json:"isAuthorizationFinished"`
	Error              string
	ErrorCode          string      `json:"error_code"`
	Access             string      `json:"access_token"`
	Refresh            string      `json:"refresh_token"`
	Lifetime           json.Number `json:"expires_in"`
	TokenType          string      `json:"token_type"`
}

var actionName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,40}$`)
var phone = regexp.MustCompile(`^\+7[0-9]{10}$`)
var digits = regexp.MustCompile(`^[0-9]{6,8}$`)

func (a *Impl) post(ctx context.Context, stage, path, cid string, form url.Values, device identity, session Session) (reply, error) {
	var result reply
	endpoint := authBase + path
	if cid != "" {
		endpoint += "?" + url.Values{"cid": {cid}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return result, errors.New("AUTH_REQUEST_INVALID")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("User-Agent", session.UserAgent)
	req.Header.Set("X-Client-Info", session.ClientInfo)
	if stage == "exchange" || stage == "refresh" {
		req.SetBasicAuth(clientID, "")
		req.Header.Set("X-SSO-No-Adapter", "true")
		if stage == "refresh" {
			req.Header.Set("X-Content-Id", device.StableID)
		}
	}
	resp, err := a.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		return result, fmt.Errorf("AUTH_NETWORK_ERROR stage=%s", stage)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return result, fmt.Errorf("AUTH_READ_ERROR stage=%s", stage)
	}
	parseErr := json.Unmarshal(data, &result)
	if stage == "refresh" && (resp.StatusCode == 401 || result.Error == "invalid_grant" || result.ErrorCode == "invalid_grant") {
		return reply{}, ErrLogin
	}
	if resp.StatusCode != 200 || result.Error != "" || result.ErrorCode != "" {
		// Never include server-provided descriptions, codes or identifiers.
		reason := "AUTH_REJECTED"
		switch resp.StatusCode {
		case 429:
			reason = "AUTH_RATE_LIMITED"
		case 500, 502, 503, 504:
			reason = "AUTH_SERVER_ERROR"
		}
		return reply{}, fmt.Errorf("%s stage=%s HTTP=%d", reason, stage, resp.StatusCode)
	}
	if parseErr != nil {
		return reply{}, fmt.Errorf("AUTH_INVALID_RESPONSE stage=%s", stage)
	}
	return result, nil
}

// Exchange authenticates once or rotates an existing session without prompting.
func (a *Impl) Exchange(ctx context.Context, old *Credentials) (Credentials, error) {
	local := *a.client
	local.Jar, _ = cookiejar.New(nil)
	flow := Impl{client: &local, prompt: a.prompt}
	if old != nil {
		var device identity
		if json.Unmarshal(old.Identity, &device) != nil || device.StableID == "" || device.TinkoffDeviceID == "" || old.Refresh == "" {
			return Credentials{}, ErrCache
		}
		device.normalize()
		raw, err := json.Marshal(device)
		if err != nil {
			return Credentials{}, ErrCache
		}
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {old.Refresh}, "device_id": {device.TinkoffDeviceID}, "old_device_id": {device.TinkoffDeviceID}, "fingerprint": {device.StableID}}
		session := old.Session
		session.UserAgent = buildUserAgent(device)
		session.ClientInfo = buildClientInfo()
		return flow.tokens(ctx, "refresh", form, device, session, raw)
	}
	return flow.login(ctx)
}

func (a *Impl) login(ctx context.Context) (Credentials, error) {
	if a.prompt == nil {
		return Credentials{}, ErrLogin
	}
	deviceID := uuid()
	device := identity{
		DeviceID:        deviceID,
		TinkoffDeviceID: uuid(),
		StableID:        uuid(),
		OldDeviceID:     deviceID,
	}
	device.normalize()
	raw, _ := json.Marshal(device)
	session := Session{UserAgent: buildUserAgent(device), ClientInfo: buildClientInfo()}
	var random [32]byte
	rand.Read(random[:])
	verifier := base64.RawURLEncoding.EncodeToString(random[:])
	digest := sha256.Sum256([]byte(verifier))
	form := url.Values{
		"client_id": {clientID}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"response_mode": {"json"}, "display": {"json"}, "device_id": {device.TinkoffDeviceID},
		"client_version": {version}, "vendor": {"tinkoff_android"},
		"claims":         {`{"id_token":{"given_name":null, "phone_number": null, "picture": null}}`},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"},
	}
	step, err := a.post(ctx, "authorize", "authorize", "", form, device, session)
	seen := map[string]bool{}
	for err == nil {
		if step.Code != "" {
			if step.Finished != nil && !*step.Finished {
				return Credentials{}, errors.New("AUTH_INCOMPLETE")
			}
			return a.tokens(ctx, "exchange", url.Values{"grant_type": {"authorization_code"}, "code": {step.Code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}, device, session, raw)
		}
		kind := step.Step
		if kind == "entry" {
			kind = "phone"
		}
		switch kind {
		case "phone", "otp", "totp", "password":
		case "selfie":
			return Credentials{}, errors.New("AUTH_SELFIE_REQUIRED")
		default:
			return Credentials{}, errors.New("AUTH_UNSUPPORTED_STEP")
		}
		if seen[kind] {
			return Credentials{}, fmt.Errorf("AUTH_REPEATED_STEP stage=%s", kind)
		}
		seen[kind] = true
		if step.Action == "" {
			step.Action = "step"
		}
		if step.CID == "" || !actionName.MatchString(step.Action) || step.Action == "token" || step.Action == "authorize" {
			return Credentials{}, fmt.Errorf("AUTH_INVALID_CHALLENGE stage=%s", kind)
		}
		if kind == "otp" && step.Token == "" {
			return Credentials{}, errors.New("AUTH_MISSING_OTP_CONTEXT")
		}
		answer, promptErr := a.prompt(kind)
		if promptErr != nil {
			return Credentials{}, promptErr
		}
		if answer == "" {
			return Credentials{}, errors.New("AUTH_CANCELLED")
		}
		if kind == "phone" {
			answer = strings.NewReplacer(" ", "", "-", "", "(", "", ")", "").Replace(answer)
			if !phone.MatchString(answer) {
				return Credentials{}, errors.New("AUTH_INVALID_PHONE_FORMAT")
			}
		}
		if (kind == "totp" || kind == "otp") && !digits.MatchString(answer) {
			return Credentials{}, errors.New("AUTH_INVALID_CODE_FORMAT")
		}
		field := kind
		if kind == "totp" {
			field = "totpCode"
		}
		form = url.Values{"step": {kind}, field: {answer}}
		if (kind == "otp" || kind == "totp") && step.Token != "" {
			form.Set("token", step.Token)
		}
		if kind == "phone" {
			fingerprint, fpErr := buildFingerprintJSON(device, step.CID, session.UserAgent, pixel7PantherA14)
			if fpErr != nil {
				return Credentials{}, errors.New("AUTH_FINGERPRINT_ERROR")
			}
			form.Set("fingerprint", fingerprint)
		}
		step, err = a.post(ctx, kind, step.Action, step.CID, form, device, session)
	}
	return Credentials{}, err
}

func (a *Impl) tokens(ctx context.Context, stage string, form url.Values, device identity, s Session, raw json.RawMessage) (Credentials, error) {
	form.Set("client_version", version)
	form.Set("vendor", "tinkoff_android")
	now := time.Now().UTC()
	token, err := a.post(ctx, stage, "token", "", form, device, s)
	if err != nil {
		return Credentials{}, err
	}
	seconds := int64(7200)
	if token.Lifetime != "" {
		seconds, err = strconv.ParseInt(string(token.Lifetime), 10, 32)
	}
	if err != nil || seconds <= 0 || token.Access == "" || token.Refresh == "" || token.TokenType != "" && !strings.EqualFold(token.TokenType, "Bearer") {
		return Credentials{}, fmt.Errorf("AUTH_INVALID_TOKENS stage=%s", stage)
	}
	s.Access = token.Access
	s.Expires = now.Add(time.Duration(seconds) * time.Second)
	return Credentials{Session: s, Refresh: token.Refresh, Issued: now, Identity: raw}, nil
}
