package tbank

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"unicode/utf8"
)

// Device profile and fingerprint payload ported from the MIT-licensed
// nikitaxru/tbank-mobile-api Python client (see LICENSE.upstream).

const (
	appVersionName = "7.32.1"
	appVersionCode = "12278"
	bundleID       = "com.idamob.tinkoff.android"
)

const (
	familyNames = "sans-serif,sans-serif-condensed,sans-serif-light," +
		"sans-serif-medium,sans-serif-black,sans-serif-thin," +
		"sans-serif-smallcaps,serif,monospace,serif-monospace," +
		"casual,cursive"

	systemFeatures = "android.hardware.bluetooth,android.hardware.camera," +
		"android.hardware.camera.autofocus,android.hardware.camera.flash," +
		"android.hardware.camera.front,android.hardware.location," +
		"android.hardware.location.gps,android.hardware.location.network," +
		"android.hardware.microphone,android.hardware.nfc," +
		"android.hardware.screen.landscape,android.hardware.screen.portrait," +
		"android.hardware.sensor.accelerometer,android.hardware.sensor.gyroscope," +
		"android.hardware.sensor.proximity,android.hardware.telephony," +
		"android.hardware.touchscreen,android.hardware.touchscreen.multitouch," +
		"android.hardware.wifi,android.software.app_widgets," +
		"android.software.backup,android.software.connectionservice," +
		"android.software.device_admin,android.software.home_screen," +
		"android.software.input_methods,android.software.print," +
		"android.software.webview"

	systemLibraries = "android.test.runner,android.test.mock,javax.obex," +
		"android.test.base,com.android.location.provider,android.ext.shared," +
		"com.android.nfc_extras,com.android.media.remotedisplay," +
		"com.android.future.usb.accessory"
)

type deviceProfile struct {
	// Build.*
	board          string
	bootloader     string
	brand          string
	device         string
	display        string
	fingerprint    string
	hardware       string
	id             string
	manufacturer   string
	model          string
	product        string
	radio          string
	versionRelease string
	screenWidth    int
	screenHeight   int
	screenDPI      int
	density        float64
	language       string
	locale         string
	timezoneName   string
	timezoneOffset int
}

var pixel7PantherA14 = deviceProfile{
	board:          "panther",
	bootloader:     "panther-1.4-10951672",
	brand:          "google",
	device:         "panther",
	display:        "UP1A.231105.003",
	fingerprint:    "google/panther/panther:14/UP1A.231105.003/11010452:user/release-keys",
	hardware:       "panther",
	id:             "UP1A.231105.003",
	manufacturer:   "Google",
	model:          "Pixel 7",
	product:        "panther",
	radio:          "g5300q-231016-240218-B-11266013",
	versionRelease: "14",
	screenWidth:    1080,
	screenHeight:   2400,
	screenDPI:      411,
	density:        2.625,
	language:       "ru",
	locale:         "ru_RU",
	timezoneName:   "Europe/Moscow",
	timezoneOffset: -180,
}

func buildUserAgent(id identity) string {
	model := id.DeviceModel
	if model == "" {
		model = pixel7PantherA14.model
	}
	fingerprint := id.BuildFingerprint
	if fingerprint == "" {
		fingerprint = pixel7PantherA14.fingerprint
	}
	return model + "/android: " + appVersionName + "/TCSMB/" + fingerprint
}

func buildClientInfo() string {
	return "/android/" + appVersionName + "-" + appVersionCode
}

// computeSSOData mirrors the Android app's anti-DDoS proof-of-possession hash.
func computeSSOData(cid, clientID, tinkoffDeviceID string) string {
	n := utf8.RuneCountInString(cid)
	m := utf8.RuneCountInString(tinkoffDeviceID)
	inner := take(cid, n/2) +
		take(tinkoffDeviceID, m/4) +
		clientID +
		takeLast(cid, n/2) +
		takeLast(tinkoffDeviceID, m*3/4) +
		sha512B64URL(tinkoffDeviceID)
	return sha512B64URL(inner)
}

func sha512B64URL(s string) string {
	sum := sha512.Sum512([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// take mirrors Kotlin String.take(n).
func take(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if n < len(r) {
		return string(r[:n])
	}
	return s
}

// takeLast mirrors Kotlin String.takeLast(n).
func takeLast(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if n >= len(r) {
		return s
	}
	return string(r[len(r)-n:])
}

// fingerprintPayload has exactly the 64 fields and order expected by the
// Android app's serializer. Types are significant: some flags are ints and
// others are booleans.
type fingerprintPayload struct {
	AppVersion                                string   `json:"appVersion"`
	ClientLanguage                            string   `json:"clientLanguage"`
	ClientTimezone                            int      `json:"clientTimezone"`
	TimeZoneName                              string   `json:"timeZoneName"`
	Latitude                                  *float64 `json:"latitude"`
	Longitude                                 *float64 `json:"longitude"`
	MobileDeviceModel                         string   `json:"mobileDeviceModel"`
	MobileDeviceOS                            string   `json:"mobileDeviceOs"`
	MobileDeviceOSVersion                     string   `json:"mobileDeviceOsVersion"`
	MobilePhoneNumber                         string   `json:"mobilePhoneNumber"`
	IMEI                                      string   `json:"imei"`
	SubscriptionID                            string   `json:"subscriptionId"`
	ScreenDPI                                 int      `json:"screenDpi"`
	ScreenHeight                              int      `json:"screenHeight"`
	ScreenWidth                               int      `json:"screenWidth"`
	ScreenResolution                          string   `json:"screenResolution"`
	UserAgent                                 string   `json:"userAgent"`
	AuthType                                  string   `json:"authType"`
	AuthTypeSetDate                           string   `json:"authTypeSetDate"`
	MobileDeviceID                            string   `json:"mobileDeviceId"`
	TDeviceID                                 string   `json:"tDeviceId"`
	ConnectionType                            string   `json:"connectionType"`
	MarketingID                               string   `json:"MarketingID"`
	RootFlag                                  bool     `json:"root_flag"`
	Emulator                                  int      `json:"emulator"`
	Debug                                     int      `json:"debug"`
	LockedDevice                              int      `json:"lockedDevice"`
	BiometricsSupport                         int      `json:"biometricsSupport"`
	AutologinOn                               bool     `json:"autologinOn"`
	AutologinUsed                             bool     `json:"autologinUsed"`
	FrontCameraAvailable                      bool     `json:"frontCameraAvailable"`
	BackCameraAvailable                       bool     `json:"backCameraAvailable"`
	BundleID                                  string   `json:"bundleId"`
	SSOData                                   string   `json:"ssoData"`
	ICCID                                     string   `json:"ICCID"`
	IMSI                                      string   `json:"IMSI"`
	SerialNumber                              string   `json:"serialNumber"`
	MobileDeviceName                          string   `json:"mobileDeviceName"`
	Locale                                    string   `json:"locale"`
	FamilyNames                               string   `json:"familyNames"`
	IdentifierForVendor                       string   `json:"identifierForVendor"`
	SystemFont                                string   `json:"systemFont"`
	SystemFontSize                            string   `json:"systemFontSize"`
	BuildBoard                                string   `json:"buildBoard"`
	BuildBootloader                           string   `json:"buildBootloader"`
	BuildBrand                                string   `json:"buildBrand"`
	BuildDevice                               string   `json:"buildDevice"`
	BuildDisplay                              string   `json:"buildDisplay"`
	BuildFingerprint                          string   `json:"buildFingerprint"`
	BuildHardware                             string   `json:"buildHardware"`
	BuildID                                   string   `json:"buildID"`
	BuildManufacturer                         string   `json:"buildManufacturer"`
	BuildProduct                              string   `json:"buildProduct"`
	BuildRadio                                string   `json:"buildRadio"`
	DisplayMetricsDensity                     string   `json:"displayMetricsDensity"`
	DisplayMetricsScaledDensity               string   `json:"displayMetricsScaledDensity"`
	PackageManagerGetSystemAvailableFeatures  string   `json:"packageManagerGetSystemAvailableFeatures"`
	PackageManagerGetSystemSharedLibraryNames string   `json:"packageManagerGetSystemSharedLibraryNames"`
	StatFsGetTotalBytes                       string   `json:"statFsGetTotalBytes"`
	TelephonyManagerGroupIdentifierLevel1     string   `json:"telephonyManagerGroupIdentifierLevel1"`
	IsVPNConnected                            bool     `json:"isVpnConnected"`
	DeviceOS                                  string   `json:"deviceOs"`
	AdvertisingID                             string   `json:"advertisingID"`
	Contacts                                  int      `json:"contacts"`
}

func buildFingerprintPayload(id identity, ssoData, userAgent string, p deviceProfile) fingerprintPayload {
	density := strconv.FormatFloat(p.density, 'f', -1, 64)
	return fingerprintPayload{
		AppVersion:                               appVersionName,
		ClientLanguage:                           p.language,
		ClientTimezone:                           p.timezoneOffset,
		TimeZoneName:                             p.timezoneName,
		MobileDeviceModel:                        p.model,
		MobileDeviceOS:                           "Android",
		MobileDeviceOSVersion:                    p.versionRelease,
		ScreenDPI:                                p.screenDPI,
		ScreenHeight:                             p.screenHeight,
		ScreenWidth:                              p.screenWidth,
		ScreenResolution:                         strconv.Itoa(p.screenWidth) + "x" + strconv.Itoa(p.screenHeight),
		UserAgent:                                userAgent,
		MobileDeviceID:                           id.DeviceID,
		TDeviceID:                                id.TinkoffDeviceID,
		ConnectionType:                           "wifi",
		LockedDevice:                             1,
		BiometricsSupport:                        1,
		FrontCameraAvailable:                     true,
		BackCameraAvailable:                      true,
		BundleID:                                 bundleID,
		SSOData:                                  ssoData,
		MobileDeviceName:                         p.model,
		Locale:                                   p.locale,
		FamilyNames:                              familyNames,
		IdentifierForVendor:                      id.StableID,
		SystemFont:                               "sans-serif",
		SystemFontSize:                           "1.0",
		BuildBoard:                               p.board,
		BuildBootloader:                          p.bootloader,
		BuildBrand:                               p.brand,
		BuildDevice:                              p.device,
		BuildDisplay:                             p.display,
		BuildFingerprint:                         p.fingerprint,
		BuildHardware:                            p.hardware,
		BuildID:                                  p.id,
		BuildManufacturer:                        p.manufacturer,
		BuildProduct:                             p.product,
		BuildRadio:                               p.radio,
		DisplayMetricsDensity:                    density,
		DisplayMetricsScaledDensity:              density,
		PackageManagerGetSystemAvailableFeatures: systemFeatures,
		PackageManagerGetSystemSharedLibraryNames: systemLibraries,
		StatFsGetTotalBytes:                       "120000000000",
		DeviceOS:                                  "Android",
		AdvertisingID:                             id.StableID,
	}
}

func buildFingerprintJSON(id identity, cid, userAgent string, p deviceProfile) (string, error) {
	payload := buildFingerprintPayload(id, computeSSOData(cid, clientID, id.TinkoffDeviceID), userAgent, p)
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
