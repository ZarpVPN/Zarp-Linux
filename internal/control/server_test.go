package control

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ZarpVPN/Zarp-Linux/internal/core"
)

func TestUnixControlLifecycleAndRequestValidation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engine := core.NewEngine(&core.DemoBackend{}, core.DefaultConfig(), func(core.Config) error { return nil }, true)
	defer engine.Close(context.Background())
	server := &Server{Engine: engine, Authorize: Policy("", true)}
	socket := filepath.Join(t.TempDir(), "control.sock")
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(ctx, socket) }()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	response, err := CallMode(ctx, socket, "status", nil, true)
	if err != nil || !response.OK {
		t.Fatal("control status failed", err)
	}
	if _, err = CallMode(ctx, socket, "connect", nil, false); err == nil {
		t.Fatal("system and demo commands must not be interchangeable")
	}
	for _, request := range []string{`{"version":1,"command":"status","command":"disconnect"}`, `{"version":99,"command":"status"}`, `{"version":1,"command":"configure","params":{"source":"warp","unsafe":true}}`, `{"version":1,"command":"execute","params":{"shell":"id"}}`} {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write([]byte(request + "\n"))
		var result Response
		if err = json.NewDecoder(conn).Decode(&result); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if result.OK {
			t.Fatal("unsafe request accepted")
		}
	}
	// A connected client that never sends a frame must not prevent shutdown.
	stalled, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	cancel()
	select {
	case err = <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("stalled client prevented service shutdown")
	}
}

type subscriptionBackend struct {
	core.DemoBackend
	body string
}

func (b *subscriptionBackend) DownloadSubscription(context.Context, string, core.Config, func(string)) ([]byte, error) {
	return []byte(b.body), nil
}

func TestImportReplacesOneSourceWithoutReturningCredentials(t *testing.T) {
	backend := &subscriptionBackend{body: "trojan://subscription-fixture@cached.example:443"}
	e := core.NewEngine(backend, core.DefaultConfig(), func(core.Config) error { return nil }, true)
	defer e.Close(context.Background())
	s := &Server{Engine: e}
	ctx := context.Background()
	result, err := s.importSource(ctx, "Example", "trojan://private-password@example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(result)
	if strings.Contains(string(data), "private-password") {
		t.Fatal("credential leaked in import result")
	}
	before := e.Config()
	invalid := &core.SourceOptions{DNS: "127.0.0.1"}
	if _, err := s.importConfiguredSource(ctx, "Replacement", "trojan://fixture@new.example:443", invalid); err == nil {
		t.Fatal("invalid options accepted")
	}
	if core.Fingerprint(before) != core.Fingerprint(e.Config()) {
		t.Fatal("failed import changed the previous configuration")
	}
	const url = "https://example.com/list?token=secret-token"
	result, err = s.importSource(ctx, "Subscription", url)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = json.Marshal(result)
	if strings.Contains(string(data), "secret-token") {
		t.Fatal("subscription token leaked")
	}
	cfg := e.Config()
	if len(cfg.Sources) != 1 || cfg.Sources[0].URL != url || len(cfg.Sources[0].Servers) != 1 {
		t.Fatal("import did not replace the previous source")
	}
	if err = e.Update(func(c *core.Config) error {
		c.Settings.Source = cfg.Sources[0].ID
		c.Settings.Server = cfg.Sources[0].Servers[0].ID
		c.Settings.PerApp = true
		c.Settings.Applications = []string{"/usr/bin/test-browser"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.importSource(ctx, "Subscription", url); err != nil {
		t.Fatal(err)
	}
	if err = e.Update(func(c *core.Config) error { c.Settings.Source = "warp"; return nil }); err != nil {
		t.Fatal(err)
	}
	backend.body = ""
	if _, err = s.importSource(ctx, "Replacement", "https://other.example/list"); err == nil {
		t.Fatal("accepted an empty replacement subscription")
	}
	saved := e.Config()
	if len(saved.Sources) != 1 || saved.Sources[0].URL != url || saved.Settings.Server != cfg.Sources[0].Servers[0].ID || !saved.Settings.PerApp {
		t.Fatal("switching to WARP or failing to refresh discarded the server settings")
	}
}
