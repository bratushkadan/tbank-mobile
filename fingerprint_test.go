package tbank

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestComputeSSODataGroundTruth(t *testing.T) {
	result := computeSSOData("r7XclqFAE9s0AcOf5g", "tinkoff-mb-app", "c371229f-319c-4f39-b9b5-45d87808c95b")
	want := "ZW_xd1P02YCFp44YcJ-kObtUi4d0wz9mgeAaJLh2WlYqENsavaU5LB9xi07AFMYTQJGaScUkOAXMMGE8tKHYTQ"
	if result != want {
		t.Fatalf("ssoData mismatch: got %q", result)
	}
}

func TestTakeHelpers(t *testing.T) {
	if take("abcdef", 3) != "abc" || take("abc", 10) != "abc" || take("abc", 0) != "" || take("abc", -1) != "" {
		t.Fatal("bad take")
	}
	if takeLast("abcdef", 3) != "def" || takeLast("abcdef", 0) != "" || takeLast("abcdef", 10) != "abcdef" {
		t.Fatal("bad takeLast")
	}
	uuid := "c371229f-319c-4f39-b9b5-45d87808c95b"
	if takeLast(uuid, 27) != uuid[9:] {
		t.Fatal("bad takeLast UUID slice")
	}
}

func TestFingerprintPayload(t *testing.T) {
	id := identity{
		DeviceID:         "00000000-0000-0000-0000-000000000001",
		TinkoffDeviceID:  "00000000-0000-0000-0000-000000000002",
		StableID:         "00000000-0000-0000-0000-000000000003",
		OldDeviceID:      "00000000-0000-0000-0000-000000000001",
		DeviceModel:      "Pixel 7",
		BuildFingerprint: "google/panther/panther:14/UP1A.231105.003/11010452:user/release-keys",
	}
	raw, err := buildFingerprintJSON(id, "cid", "dummy UA", pixel7PantherA14)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, ": ") || strings.Contains(raw, ", ") {
		t.Fatal("JSON is not compact")
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload) != 64 {
		t.Fatalf("expected 64 fields, got %d", len(payload))
	}
	required := []string{
		"appVersion", "bundleId", "userAgent", "mobileDeviceId", "tDeviceId",
		"ssoData", "buildFingerprint", "buildBoard", "buildBrand",
		"buildManufacturer", "isVpnConnected", "contacts",
	}
	for _, key := range required {
		if _, ok := payload[key]; !ok {
			t.Fatalf("missing key %s", key)
		}
	}
	if payload["mobileDeviceId"] != id.DeviceID || payload["tDeviceId"] != id.TinkoffDeviceID ||
		payload["identifierForVendor"] != id.StableID || payload["advertisingID"] != id.StableID {
		t.Fatal("identity IDs not injected")
	}
	if payload["buildBoard"] != "panther" || payload["buildBrand"] != "google" ||
		payload["buildManufacturer"] != "Google" || payload["mobileDeviceModel"] != "Pixel 7" {
		t.Fatal("device profile not injected")
	}
	if payload["latitude"] != nil || payload["longitude"] != nil {
		t.Fatal("latitude/longitude must be null")
	}
	if _, ok := payload["root_flag"].(bool); !ok {
		t.Fatal("root_flag must be bool")
	}
	for _, key := range []string{"screenDpi", "screenHeight", "screenWidth", "emulator", "debug", "lockedDevice", "biometricsSupport"} {
		v, ok := payload[key].(float64)
		if !ok || v != float64(int(v)) {
			t.Fatalf("%s must be int", key)
		}
	}
	if payload["screenDpi"] != float64(411) || payload["screenResolution"] != "1080x2400" ||
		payload["displayMetricsDensity"] != "2.625" || payload["ssoData"] != computeSSOData("cid", clientID, id.TinkoffDeviceID) {
		t.Fatal("unexpected profile values")
	}
}

func TestDeviceHeaders(t *testing.T) {
	id := identity{}
	id.normalize()
	if got := buildUserAgent(id); got != "Pixel 7/android: 7.32.1/TCSMB/google/panther/panther:14/UP1A.231105.003/11010452:user/release-keys" {
		t.Fatalf("unexpected user agent: %s", got)
	}
	if got := buildClientInfo(); got != "/android/7.32.1-12278" {
		t.Fatalf("unexpected client info: %s", got)
	}
}
