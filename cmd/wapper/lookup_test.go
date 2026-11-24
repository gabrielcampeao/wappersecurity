package main

import (
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
)

// countingListener counts the connections accepted, to show that the lookups reuse one.
type countingListener struct {
	net.Listener
	count *atomic.Int32
}

func (l countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.count.Add(1)
	}
	return conn, err
}

func TestLookupsReuseTheConnection(t *testing.T) {
	var connections atomic.Int32
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := countingListener{raw, &connections}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ok": true}`)
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })

	url := "http://" + raw.Addr().String() + "/"
	for i := 0; i < 5; i++ {
		document, status := getJSON(url, second)
		equal(t, status, 200)
		equal(t, document["ok"], true)
	}
	// Five queries, one connection: the client kept it alive.
	if got := connections.Load(); got != 1 {
		t.Fatalf("5 queries opened %d connections, want 1", got)
	}
}

func TestGetJSONDrainsOnError(t *testing.T) {
	// A non-200 answer still leaves the connection reusable.
	var connections atomic.Int32
	raw, _ := net.Listen("tcp", "127.0.0.1:0")
	listener := countingListener{raw, &connections}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", 404)
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })

	url := "http://" + raw.Addr().String() + "/"
	for i := 0; i < 3; i++ {
		_, status := getJSON(url, second)
		equal(t, status, 404)
	}
	if got := connections.Load(); got != 1 {
		t.Fatalf("3 queries opened %d connections, want 1", got)
	}
}
