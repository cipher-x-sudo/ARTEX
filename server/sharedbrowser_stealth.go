package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

// Browser-side stealth profile for the shared browser. The network proxy already
// forwards the browser's own headers/TLS fingerprint; Xvfb + SwiftShader still
// expose obvious automation/VM signals to JavaScript checks (Cloudflare Turnstile,
// reCAPTCHA, etc.). This is the opt-in ARTEX_BROWSER_STEALTH=true counterpart of
// sharedBrowserArgs' stealth flags: a deterministic per-profile JS environment
// patch plus CDP timezone/locale emulation.

type sharedBrowserStealthProfile struct {
	Seed                string   `json:"seed"`
	Language            string   `json:"language"`
	Languages           []string `json:"languages"`
	HardwareConcurrency int      `json:"hardwareConcurrency"`
	DeviceMemory        int      `json:"deviceMemory"`
	ScreenWidth         int      `json:"screenWidth"`
	ScreenHeight        int      `json:"screenHeight"`
	GpuVendor           string   `json:"gpuVendor"`
	GpuRenderer         string   `json:"gpuRenderer"`
	Quota               int64    `json:"quota"`
	Usage               int64    `json:"usage"`
}

func sharedBrowserStealthEnabled(headed bool) bool {
	return headed && os.Getenv("ARTEX_BROWSER_STEALTH") == "true"
}

func (b *sharedBrowser) stealthEnabled() bool {
	return b != nil && sharedBrowserStealthEnabled(b.cfg.Headed)
}

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func sharedBrowserLocale() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_BROWSER_LOCALE")); v != "" {
		return v
	}
	return "en-US"
}

func sharedBrowserTimezone() string {
	return strings.TrimSpace(os.Getenv("ARTEX_BROWSER_TIMEZONE"))
}

func sharedBrowserAcceptLanguage(locale string) string {
	base := strings.Split(strings.ReplaceAll(locale, "_", "-"), "-")[0]
	if base == "" || base == locale {
		return locale + ",en;q=0.9"
	}
	return locale + "," + base + ";q=0.9"
}

var stealthGPUs = []struct{ vendor, renderer string }{
	{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650, OpenGL 4.6.0)"},
	{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 620, OpenGL 4.6.0)"},
	{"Google Inc. (AMD)", "ANGLE (AMD, Radeon RX 580 Series, OpenGL 4.6.0)"},
}

func sharedBrowserStealthProfileFor(scope string) sharedBrowserStealthProfile {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		scope = "default"
	}
	sum := sha256.Sum256([]byte("artex-shared-browser-env:" + scope))
	locale := sharedBrowserLocale()
	langs := []string{locale}
	if base := strings.Split(strings.ReplaceAll(locale, "_", "-"), "-")[0]; base != "" && base != locale {
		langs = append(langs, base)
	}
	hwChoices := []int{8, 12, 16}
	memChoices := []int{8, 8, 16}
	gpu := stealthGPUs[int(sum[4])%len(stealthGPUs)]
	return sharedBrowserStealthProfile{
		Seed:                hex.EncodeToString(sum[:8]),
		Language:            locale,
		Languages:           langs,
		HardwareConcurrency: hwChoices[int(sum[0])%len(hwChoices)],
		DeviceMemory:        memChoices[int(sum[1])%len(memChoices)],
		ScreenWidth:         envInt("ARTEX_BROWSER_SCREEN_WIDTH", sharedBrowserWidth),
		ScreenHeight:        envInt("ARTEX_BROWSER_SCREEN_HEIGHT", sharedBrowserHeight),
		GpuVendor:           gpu.vendor,
		GpuRenderer:         gpu.renderer,
		Quota:               120_000_000_000 + int64(sum[2]%20)*1_000_000_000,
		Usage:               8_000_000 + int64(sum[3]%20)*250_000,
	}
}

const sharedBrowserEnvironmentScriptTemplate = `(() => {
  const marker = '__artexBrowserEnvironmentV1';
  if (window[marker]) return;
  const p = __PROFILE__;
  try { Object.defineProperty(window, marker, {value: p.seed, configurable: false}); } catch (_) {}
  const getter = (target, key, value) => {
    try { Object.defineProperty(target, key, {configurable: true, get: () => value}); } catch (_) {}
  };
  try {
    const proto = Object.getPrototypeOf(navigator);
    if (proto && Object.getOwnPropertyDescriptor(proto, 'webdriver')) {
      Object.defineProperty(proto, 'webdriver', {get: () => undefined, configurable: true, enumerable: true});
    }
  } catch (_) {}
  try { Object.defineProperty(navigator, 'webdriver', {get: () => undefined, configurable: true, enumerable: true}); } catch (_) {}
  getter(Navigator.prototype, 'language', p.language);
  getter(Navigator.prototype, 'languages', p.languages.slice());
  getter(Navigator.prototype, 'hardwareConcurrency', p.hardwareConcurrency);
  getter(Navigator.prototype, 'deviceMemory', p.deviceMemory);
  getter(Navigator.prototype, 'maxTouchPoints', 0);
  getter(Navigator.prototype, 'pdfViewerEnabled', true);
  getter(Screen.prototype, 'width', p.screenWidth);
  getter(Screen.prototype, 'height', p.screenHeight);
  getter(Screen.prototype, 'availWidth', p.screenWidth);
  getter(Screen.prototype, 'availHeight', p.screenHeight);
  getter(Screen.prototype, 'colorDepth', 24);
  getter(Screen.prototype, 'pixelDepth', 24);
  try {
    document.hasFocus = () => true;
    if (Object.getOwnPropertyDescriptor(Document.prototype, 'hidden')) {
      Object.defineProperty(Document.prototype, 'hidden', {get: () => false, configurable: true});
    }
    if (Object.getOwnPropertyDescriptor(Document.prototype, 'visibilityState')) {
      Object.defineProperty(Document.prototype, 'visibilityState', {get: () => 'visible', configurable: true});
    }
  } catch (_) {}
  try {
    const mimeTypes = [{type: 'application/pdf', suffixes: 'pdf', description: 'Portable Document Format'}];
    const plugins = [{name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 1}];
    plugins.item = i => plugins[Number(i)] || null;
    plugins.namedItem = n => plugins.find(x => x.name === n) || null;
    mimeTypes.item = i => mimeTypes[Number(i)] || null;
    mimeTypes.namedItem = n => mimeTypes.find(x => x.type === n) || null;
    getter(Navigator.prototype, 'plugins', plugins);
    getter(Navigator.prototype, 'mimeTypes', mimeTypes);
  } catch (_) {}
  const patchWebGL = proto => {
    if (!proto || typeof proto.getParameter !== 'function') return;
    const original = proto.getParameter;
    proto.getParameter = function(key) {
      if (key === 37445 || key === 7936) return p.gpuVendor;
      if (key === 37446 || key === 7937) return p.gpuRenderer;
      return original.apply(this, arguments);
    };
  };
  try { patchWebGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype); } catch (_) {}
  try { patchWebGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype); } catch (_) {}
  try {
    if (!navigator.gpu) {
      const adapter = {
        features: new Set(['texture-compression-bc']),
        limits: {maxTextureDimension2D: 8192, maxBindGroups: 4},
        requestDevice: async () => ({features: new Set(), limits: {}}),
        requestAdapterInfo: async () => ({vendor: p.gpuVendor, architecture: '', device: p.gpuRenderer, description: ''}),
      };
      getter(Navigator.prototype, 'gpu', {requestAdapter: async () => adapter, getPreferredCanvasFormat: () => 'bgra8unorm'});
    }
  } catch (_) {}
  try {
    if (navigator.storage) {
      navigator.storage.estimate = async () => ({quota: p.quota, usage: p.usage});
      navigator.storage.persisted = async () => false;
    }
  } catch (_) {}
  try {
    if (navigator.mediaDevices && !navigator.mediaDevices.enumerateDevices) {
      navigator.mediaDevices.enumerateDevices = async () => [];
    }
  } catch (_) {}
  try {
    window.chrome = window.chrome || {};
    window.chrome.runtime = window.chrome.runtime || {};
    window.chrome.app = window.chrome.app || {isInstalled: false};
  } catch (_) {}
  try {
    if (!performance.memory) {
      getter(performance, 'memory', {jsHeapSizeLimit: 4294705152, totalJSHeapSize: 32000000, usedJSHeapSize: 18000000});
    }
  } catch (_) {}
  try {
    if (document.fonts && typeof document.fonts.check !== 'function') document.fonts.check = () => true;
  } catch (_) {}
})();`

const sharedBrowserProfilePlaceholder = "__PROFILE__"

func sharedBrowserEnvironmentScript(profile sharedBrowserStealthProfile) string {
	b, err := json.Marshal(profile)
	if err != nil {
		b = []byte("{}")
	}
	return strings.Replace(sharedBrowserEnvironmentScriptTemplate, sharedBrowserProfilePlaceholder, string(b), 1)
}

func (b *sharedBrowser) applyPageStealth(ctx context.Context, sid string, conn *cdpConn) {
	if !b.stealthEnabled() || sid == "" || conn == nil {
		return
	}
	mode := os.Getenv("ARTEX_BROWSER_CDP_EMULATION")
	if mode == "false" {
		return
	}
	if mode == "tz" {
		if tz := sharedBrowserTimezone(); tz != "" {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if _, err := conn.Call(cctx, sid, "Emulation.setTimezoneOverride", map[string]any{"timezoneId": tz}); err != nil {
				log.Printf("[browser] stealth Emulation.setTimezoneOverride: %v", err)
			}
		}
		return
	}
	callFocus := func() {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if _, err := conn.Call(cctx, sid, "Page.bringToFront", nil); err != nil {
			log.Printf("[browser] stealth Page.bringToFront: %v", err)
		}
		if _, err := conn.Call(cctx, sid, "Emulation.setFocusEmulationEnabled", map[string]any{"enabled": true}); err != nil {
			log.Printf("[browser] stealth Emulation.setFocusEmulationEnabled: %v", err)
		}
	}
	callFocus()
	b.mu.Lock()
	scope := b.profileScope
	b.mu.Unlock()
	profile := sharedBrowserStealthProfileFor(scope)
	script := sharedBrowserEnvironmentScript(profile)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	call := func(method string, params any) {
		if _, err := conn.Call(cctx, sid, method, params); err != nil {
			log.Printf("[browser] stealth %s: %v", method, err)
		}
	}
	if os.Getenv("ARTEX_BROWSER_ENV_PATCH") != "false" {
		call("Page.enable", nil)
		call("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": script})
		call("Runtime.evaluate", map[string]any{"expression": script, "returnByValue": true})
	}
	if tz := sharedBrowserTimezone(); tz != "" {
		call("Emulation.setTimezoneOverride", map[string]any{"timezoneId": tz})
	}
	locale := sharedBrowserLocale()
	call("Emulation.setLocaleOverride", map[string]any{"locale": locale})
	call("Emulation.setDeviceMetricsOverride", map[string]any{
		"width": sharedBrowserWidth, "height": sharedBrowserHeight,
		"screenWidth": sharedBrowserWidth, "screenHeight": sharedBrowserHeight,
		"deviceScaleFactor": 1, "mobile": false,
	})
}

func (b *sharedBrowser) preparePageStealth(targetID string) {
	if !b.stealthEnabled() || targetID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(b.parent, 6*time.Second)
	defer cancel()
	sid, conn, err := b.session(ctx, targetID)
	if err != nil {
		return
	}
	// session() applies the profile on first attach only; re-apply after every
	// navigation because CDP focus/emulation is reset on a new document.
	b.applyPageStealth(ctx, sid, conn)
}

// clickTurnstileTab clicks the Cloudflare Turnstile checkbox using a real CDP
// mouse sequence. The widget lives in a cross-origin iframe, so the checkbox is
// targeted by its bounding rect (left ~10%, vertical centre), like flow2api's
// zendriver solver.
func (b *sharedBrowser) clickTurnstileTab(ctx context.Context, targetID string) {
	sid, conn, err := b.session(ctx, targetID)
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	const probe = `(() => {
    const vis = el => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
    const iframes = [...document.querySelectorAll('iframe')].filter(f => {
      const src = (f.getAttribute('src') || '') + ' ' + (f.src || '');
      return /challenges\.cloudflare\.com/i.test(src) && vis(f);
    });
    let box = iframes[0];
    if (!box) box = [...document.querySelectorAll('.cf-turnstile, #cf-challenge-running, #challenge-form')].find(vis);
    if (!box) return '';
    const r = box.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return '';
    return JSON.stringify({x: r.left + Math.max(12, Math.min(r.width * 0.1, 40)), y: r.top + r.height / 2});
  })()`
	raw, err := conn.Call(cctx, sid, "Runtime.evaluate", map[string]any{"expression": probe, "returnByValue": true})
	if err != nil {
		return
	}
	var r struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Result.Value == "" {
		return
	}
	var pt struct {
		X float64 `json:"x"`
		Y float64 `json:"y"`
	}
	if json.Unmarshal([]byte(r.Result.Value), &pt) != nil {
		return
	}
	_, _ = conn.Call(cctx, sid, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseMoved", "x": pt.X, "y": pt.Y, "button": "none",
	})
	_, _ = conn.Call(cctx, sid, "Input.dispatchMouseEvent", map[string]any{
		"type": "mousePressed", "x": pt.X, "y": pt.Y, "button": "left", "buttons": 1, "clickCount": 1,
	})
	_, _ = conn.Call(cctx, sid, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseReleased", "x": pt.X, "y": pt.Y, "button": "left", "buttons": 0, "clickCount": 1,
	})
}

// autoClickTurnstile runs from captchaLoop: once a Cloudflare Turnstile human
// check is detected, it clicks the checkbox at most every four seconds.
func (b *sharedBrowser) autoClickTurnstile(ctx context.Context) {
	if !b.stealthEnabled() {
		return
	}
	now := time.Now()
	b.mu.Lock()
	if b.operatorActiveLocked(now) {
		b.mu.Unlock()
		return
	}
	var tabs []string
	for id, c := range b.captcha {
		if strings.EqualFold(c.Kind, "Cloudflare Turnstile") {
			if last, ok := b.captchaClick[id]; !ok || now.Sub(last) >= 4*time.Second {
				b.captchaClick[id] = now
				tabs = append(tabs, id)
			}
		}
	}
	b.mu.Unlock()
	for _, id := range tabs {
		b.clickTurnstileTab(ctx, id)
	}
}
