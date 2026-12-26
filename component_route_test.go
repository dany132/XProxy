package main

import (
	"context"
	"net/http"
	"testing"
)

func TestComponentRoute(t *testing.T) {
	for _, download := range []bool{false, true} {
		ctx := context.WithValue(context.Background(), componentPortKey{}, 12345)
		c := routedComponentClient(ctx, download)
		p, e := c.Transport.(*http.Transport).Proxy(nil)
		if e != nil || p.String() != "socks5://127.0.0.1:12345" || c.CheckRedirect == nil {
			t.Fatal("route or redirect guard")
		}
		if routedComponentClient(context.Background(), download).Transport.(*http.Transport).Proxy != nil {
			t.Fatal("leaked route")
		}
	}
}
