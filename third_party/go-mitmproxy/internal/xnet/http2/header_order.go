package http2

import "context"

// Priority is one priority frame entry for the Chrome fingerprint transport.
type Priority struct {
	StreamID      uint32
	PriorityParam PriorityParam
}

// headerOrderKey carries the preferred regular header order for one request
// through the request context, so the upstream HTTP/2 encoder writes headers in
// a browser-like order instead of Go's map order.
type headerOrderKey struct{}

// WithHeaderOrder attaches a browser header order to ctx. Names are matched
// case-insensitively; headers not named in order follow in sorted order.
func WithHeaderOrder(ctx context.Context, order []string) context.Context {
	if len(order) == 0 {
		return ctx
	}
	cp := append([]string(nil), order...)
	return context.WithValue(ctx, headerOrderKey{}, cp)
}

func headerOrderFromContext(ctx context.Context) []string {
	if ctx == nil {
		return nil
	}
	order, _ := ctx.Value(headerOrderKey{}).([]string)
	return order
}
