package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"

	utls "github.com/refraction-networking/utls"

	chromehttp2 "github.com/lqqyt2423/go-mitmproxy/internal/xnet/http2"
)

// Captured Chrome 152 trust_anchors payload (0xca34). Chrome sends this
// extension in its ClientHello; keeping it makes the upstream TLS fingerprint
// closer to a real browser.
const chromeTrustAnchorsCapture = "00b80582df13020108839a648c9b2d010c08839a648c9b2d010704d679090c08839a648c9b2d010a04d679090b08839a648c9b2d010d0582df13020e08839a648c9b2d010b04d67909050582df13020d0582df13021404d679090404d679090804d679090d04d679090a04d679090708839a648c9b2d011204d67909010582df13020608839a648c9b2d01080582df13021208839a648c9b2d011304d679090f0582df13021308839a648c9b2d01090582df13020f04d6790906"

var (
	chromeTrustAnchorsOnce sync.Once
	chromeTrustAnchorsData []byte
)

func chromeTrustAnchors() []byte {
	chromeTrustAnchorsOnce.Do(func() {
		data, err := hex.DecodeString(chromeTrustAnchorsCapture)
		if err != nil {
			chromeTrustAnchorsData = []byte{0, 0}
			return
		}
		// Shuffle the anchor records while keeping the payload valid.
		payload := data[2:]
		var records [][]byte
		for i := 0; i < len(payload); {
			end := i + 1 + int(payload[i])
			if end > len(payload) {
				chromeTrustAnchorsData = data
				return
			}
			records = append(records, payload[i:end])
			i = end
		}
		for i := len(records) - 1; i > 0; i-- {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
			if err != nil {
				break
			}
			j := int(n.Int64())
			records[i], records[j] = records[j], records[i]
		}
		size := 0
		for _, r := range records {
			size += len(r)
		}
		out := make([]byte, 2, 2+size)
		binary.BigEndian.PutUint16(out, uint16(size))
		for _, r := range records {
			out = append(out, r...)
		}
		chromeTrustAnchorsData = out
	})
	return chromeTrustAnchorsData
}

var greaseSignatureSchemes = []uint16{0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}

func randomGreaseSignatureScheme() utls.SignatureScheme {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(greaseSignatureSchemes))))
	if err != nil {
		return utls.SignatureScheme(0x2a2a)
	}
	return utls.SignatureScheme(greaseSignatureSchemes[n.Int64()])
}

// chrome159ClientHelloSpec builds a Chrome-159-like ClientHello: the cipher
// order, extension set and extension order match a real Chromium 159
// ClientHello captured from tls.peet.ws. alpn is the browser's offered ALPN
// list, filtered to the protocols the target can select.
func chrome159ClientHelloSpec(alpn []string) (utls.ClientHelloSpec, error) {
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	spec := utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []byte{0},
		Extensions: []utls.TLSExtension{
			&utls.UtlsGREASEExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.CurveID(utls.GREASE_PLACEHOLDER), Data: []byte{0}},
				{Group: utls.X25519MLKEM768},
				{Group: utls.X25519},
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h2"}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				randomGreaseSignatureScheme(),
				utls.SignatureScheme(0x0904),
				utls.SignatureScheme(0x0905),
				utls.SignatureScheme(0x0906),
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.GREASE_PLACEHOLDER,
				utls.VersionTLS13,
				utls.VersionTLS12,
			}},
			&utls.SessionTicketExtension{},
			utls.BoringGREASEECH(),
			&utls.SCTExtension{},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{utls.CertCompressionBrotli}},
			&utls.SNIExtension{},
			&utls.GenericExtension{Id: 0xca34, Data: chromeTrustAnchors()},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{1}},
			&utls.StatusRequestExtension{},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.CurveID(utls.GREASE_PLACEHOLDER),
				utls.X25519MLKEM768,
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
			}},
			&utls.ALPNExtension{AlpnProtocols: alpn},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.ExtendedMasterSecretExtension{},
			&utls.UtlsGREASEExtension{},
		},
	}
	return spec, nil
}

// newChromeUpstreamTLS performs the upstream TLS handshake with a Chrome-like
// ClientHello over rawConn (which has already been dialed through the normal
// recording-proxy route/pin/global-proxy logic).
func newChromeUpstreamTLS(ctx context.Context, rawConn net.Conn, serverName string, alpn []string, insecure bool, keyLog io.Writer) (net.Conn, *tls.ConnectionState, error) {
	spec, err := chrome159ClientHelloSpec(alpn)
	if err != nil {
		return nil, nil, err
	}
	cfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecure,
		NextProtos:         alpn,
		KeyLogWriter:       keyLog,
	}
	uconn := utls.UClient(rawConn, cfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	us := uconn.ConnectionState()
	st := &tls.ConnectionState{
		Version:                     us.Version,
		HandshakeComplete:           us.HandshakeComplete,
		DidResume:                   us.DidResume,
		CipherSuite:                 us.CipherSuite,
		NegotiatedProtocol:          us.NegotiatedProtocol,
		ServerName:                  us.ServerName,
		PeerCertificates:            us.PeerCertificates,
		VerifiedChains:              us.VerifiedChains,
		SignedCertificateTimestamps: us.SignedCertificateTimestamps,
		OCSPResponse:                us.OCSPResponse,
	}
	return uconn, st, nil
}

// Chrome HTTP/2 settings and window values observed on Chromium 159.
var (
	chromeH2SettingIDs = []chromehttp2.SettingID{
		chromehttp2.SettingHeaderTableSize,
		chromehttp2.SettingEnablePush,
		chromehttp2.SettingInitialWindowSize,
		chromehttp2.SettingMaxHeaderListSize,
	}
	chromeH2Settings = map[chromehttp2.SettingID]uint32{
		chromehttp2.SettingHeaderTableSize:   65536,
		chromehttp2.SettingEnablePush:        0,
		chromehttp2.SettingInitialWindowSize: 6291456,
		chromehttp2.SettingMaxHeaderListSize: 262144,
	}
)

func newChromeHTTP2Client(tlsConn net.Conn) *http.Client {
	tr := &chromehttp2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return tlsConn, nil
		},
		DisableCompression: true,
		Settings:           chromeH2Settings,
		SettingsOrder:      chromeH2SettingIDs,
		PseudoHeaderOrder:  []string{":method", ":authority", ":scheme", ":path"},
		ConnectionFlow:     15663105,
		InitialStreamID:    1,
		HeaderPriority: &chromehttp2.PriorityParam{
			StreamDep: 0,
			Exclusive: true,
			Weight:    255,
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newChromeHTTP1Client(tlsConn net.Conn) *http.Client {
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tlsConn, nil
		},
		ForceAttemptHTTP2:  false,
		DisableCompression: true,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Chrome header order observed in real Chromium network requests. Headers not
// present in this list follow in sorted order.
var chromeHeaderOrderList = []string{
	"sec-ch-ua",
	"sec-ch-ua-mobile",
	"sec-ch-ua-platform",
	"sec-ch-ua-full-version",
	"sec-ch-ua-full-version-list",
	"sec-ch-ua-arch",
	"sec-ch-ua-bitness",
	"sec-ch-ua-platform-version",
	"sec-ch-ua-model",
	"upgrade-insecure-requests",
	"user-agent",
	"accept",
	"sec-fetch-site",
	"sec-fetch-mode",
	"sec-fetch-user",
	"sec-fetch-dest",
	"referer",
	"origin",
	"x-csrf-token",
	"x-requested-with",
	"authorization",
	"content-type",
	"content-length",
	"accept-encoding",
	"accept-language",
	"cookie",
	"priority",
}

func withChromeHeaderOrder(ctx context.Context) context.Context {
	return chromehttp2.WithHeaderOrder(ctx, chromeHeaderOrderList)
}

var errNoTLSConnection = errors.New("no upstream TLS connection")
