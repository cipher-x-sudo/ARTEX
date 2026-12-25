package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	uuid "github.com/google/uuid"
)

// client connection
type ClientConn struct {
	Id                 uuid.UUID
	Conn               net.Conn
	Tls                bool
	NegotiatedProtocol string
	UpstreamCert       bool // Connect to upstream server to look up certificate details. Default: True
	clientHello        *tls.ClientHelloInfo
}

func newClientConn(c net.Conn) *ClientConn {
	return &ClientConn{
		Id:           uuid.New(),
		Conn:         c,
		Tls:          false,
		UpstreamCert: true,
	}
}

func (c *ClientConn) MarshalJSON() ([]byte, error) {
	m := make(map[string]interface{})
	m["id"] = c.Id
	m["tls"] = c.Tls
	m["address"] = c.Conn.RemoteAddr().String()
	return json.Marshal(m)
}

// server connection
type ServerConn struct {
	Id      uuid.UUID
	Address string
	Conn    net.Conn

	client   *http.Client
	tlsConn  net.Conn
	tlsState *tls.ConnectionState
}

func newServerConn() *ServerConn {
	return &ServerConn{
		Id: uuid.New(),
	}
}

func (c *ServerConn) MarshalJSON() ([]byte, error) {
	m := make(map[string]interface{})
	m["id"] = c.Id
	m["address"] = c.Address
	peername := ""
	if c.Conn != nil {
		peername = c.Conn.RemoteAddr().String()
	}
	m["peername"] = peername
	return json.Marshal(m)
}

func (c *ServerConn) TlsState() *tls.ConnectionState {
	return c.tlsState
}

// connection context ctx key
var connContextKey = new(struct{})

// connection context
type ConnContext struct {
	ClientConn *ClientConn   `json:"clientConn"`
	ServerConn *ServerConn   `json:"serverConn"`
	Intercept  bool          `json:"intercept"` // Indicates whether to parse HTTPS
	FlowCount  atomic.Uint32 `json:"-"`         // Number of HTTP requests made on the same connection

	proxy              *Proxy
	closeAfterResponse bool                        // after http response, http server will close the connection
	dialFn             func(context.Context) error // when begin request, if there no ServerConn, use this func to dial

	respMu         sync.Mutex
	respInflight   int  // handlers currently using the upstream connection
	upstreamClosed bool // upstream closed; close the client h2 conn once idle
}

// beginResponse marks a request handler as active on this connection so an
// upstream close (for example a server GOAWAY right after its response) does
// not tear down the client connection while the response is still being
// written. HTTP/2 multiplexes several requests on one client connection.
func (c *ConnContext) beginResponse() {
	c.respMu.Lock()
	c.respInflight++
	c.respMu.Unlock()
}

func (c *ConnContext) endResponse() {
	c.respMu.Lock()
	if c.respInflight > 0 {
		c.respInflight--
	}
	closeNow := c.upstreamClosed && c.respInflight == 0 &&
		c.ClientConn != nil && c.ClientConn.Tls && c.ClientConn.NegotiatedProtocol == "h2"
	c.respMu.Unlock()
	if closeNow {
		c.scheduleClientClose()
	}
}

// scheduleClientClose lets the h2 server finish flushing the current stream
// (END_STREAM/GOAWAY) before the underlying socket is closed.
func (c *ConnContext) scheduleClientClose() {
	if c.ClientConn == nil || c.ClientConn.Conn == nil {
		return
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		c.respMu.Lock()
		stillIdle := c.respInflight == 0
		c.respMu.Unlock()
		if stillIdle {
			c.ClientConn.Conn.Close()
		}
	}()
}

// upstreamConnectionClosed closes the client connection when its upstream is
// gone. For an HTTP/2 client it waits until in-flight responses have finished
// so a GOAWAY/EOF right after an upstream response does not truncate it.
func (c *ConnContext) upstreamConnectionClosed() {
	c.respMu.Lock()
	if c.ClientConn != nil && c.ClientConn.Tls && c.ClientConn.NegotiatedProtocol == "h2" {
		c.upstreamClosed = true
		closeNow := c.respInflight == 0
		c.respMu.Unlock()
		if closeNow {
			c.scheduleClientClose()
		}
		return
	}
	c.respMu.Unlock()
	if !c.closeAfterResponse && c.ClientConn != nil && c.ClientConn.Conn != nil {
		c.ClientConn.Conn.Close()
	}
}

func newConnContext(c net.Conn, proxy *Proxy) *ConnContext {
	clientConn := newClientConn(c)
	return &ConnContext{
		ClientConn: clientConn,
		proxy:      proxy,
	}
}

func (connCtx *ConnContext) Id() uuid.UUID {
	return connCtx.ClientConn.Id
}
