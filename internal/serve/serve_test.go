package serve

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"lazascope/internal/detect"
	"lazascope/internal/model"
	"lazascope/internal/rules"
	"lazascope/internal/sample"
)

const testToken = "0123456789abcdef0123456789abcdef"

func demoLook() (*model.Snapshot, []rules.Finding) {
	s := sample.PC()
	return s, rules.Check(s)
}

func newTest(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.Port, cfg.Token, cfg.Version, cfg.OS = 8790, testToken, "test", "linux"
	if cfg.Look == nil {
		cfg.Look = demoLook
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func get(h http.Handler, method, target, host, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestGuard(t *testing.T) {
	s := newTest(t, Config{Origins: []string{"http://127.0.0.1:8800"}})
	h := s.Handler()
	ok := "/health?t=" + testToken
	cases := []struct {
		name, target, host, origin string
		want                       int
	}{
		{"right token and host", ok, "127.0.0.1:8790", "", 200},
		{"localhost name", ok, "localhost:8790", "", 200},
		{"no token", "/health", "127.0.0.1:8790", "", 403},
		{"wrong token", "/health?t=" + strings.Repeat("f", 32), "127.0.0.1:8790", "", 403},
		{"borrowed host name", ok, "evil.example:8790", "", 421},
		{"wrong port in host", ok, "127.0.0.1:9999", "", 421},
		{"Misty origin", ok, "127.0.0.1:8790", "http://127.0.0.1:8800", 200},
		{"other origin", ok, "127.0.0.1:8790", "http://evil.example", 403},
	}
	for _, c := range cases {
		if got := get(h, "GET", c.target, c.host, c.origin).Code; got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
	w := get(h, "GET", ok, "127.0.0.1:8790", "")
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'self' http://127.0.0.1:8800") {
		t.Errorf("embedding is not limited to the Misty GUI: %q", csp)
	}
}

// The server may only accept connections on 127.0.0.1, never open one: the
// network boundary test lets this package use net for that and no more.
func TestOnlyListensOnLoopback(t *testing.T) {
	src, err := os.ReadFile("serve.go")
	if err != nil {
		t.Fatal(err)
	}
	code := string(src)
	for _, never := range []string{"net.Dial", "http.Get", "http.Post", "http.Client", "http.DefaultClient", "net.Listen(\"tcp\", \":", "0.0.0.0"} {
		if strings.Contains(code, never) {
			t.Errorf("serve.go uses %s", never)
		}
	}
	if !strings.Contains(code, `net.JoinHostPort("127.0.0.1"`) {
		t.Error("serve.go no longer binds 127.0.0.1")
	}
}

func TestNewRefuses(t *testing.T) {
	bad := []Config{
		{Port: 8790, Token: testToken},                                         // no look
		{Port: 0, Token: testToken, Look: demoLook},                            // no port
		{Port: 8790, Token: "short", Look: demoLook},                           // weak token
		{Port: 8790, Token: testToken, Look: demoLook, Origins: []string{"*"}}, // not an origin
	}
	for i, cfg := range bad {
		if _, err := New(cfg); err == nil {
			t.Errorf("case %d: accepted", i)
		}
	}
}

func TestPagesAfterLook(t *testing.T) {
	s := newTest(t, Config{Demo: true})
	h := s.Handler()
	if w := get(h, "GET", "/?t="+testToken, "127.0.0.1:8790", ""); !strings.Contains(w.Body.String(), "first look") {
		t.Fatalf("before a look the page should say it is looking, got %q", w.Body.String()[:min(200, w.Body.Len())])
	}
	if w := get(h, "GET", "/report.json?t="+testToken, "127.0.0.1:8790", ""); w.Code != 503 {
		t.Errorf("data before a look: got %d, want 503", w.Code)
	}
	s.rescan()
	home := get(h, "GET", "/?t="+testToken, "127.0.0.1:8790", "").Body.String()
	for _, want := range []string{"<nav", "Look again", "Made-up PC", "/report.json?t=" + testToken, "</html>"} {
		if !strings.Contains(home, want) {
			t.Errorf("home page lacks %q", want)
		}
	}
	data := get(h, "GET", "/report.json?t="+testToken, "127.0.0.1:8790", "")
	var parsed map[string]any
	if err := json.Unmarshal(data.Body.Bytes(), &parsed); err != nil || len(parsed) == 0 {
		t.Errorf("report.json is not data: %v", err)
	}
	if !strings.Contains(data.Header().Get("Content-Disposition"), "lazascope-report.json") {
		t.Error("report.json is not offered as a file")
	}
	var health map[string]any
	json.Unmarshal(get(h, "GET", "/health?t="+testToken, "127.0.0.1:8790", "").Body.Bytes(), &health)
	if health["ok"] != true || health["os"] != "linux" || health["taken"] == nil {
		t.Errorf("health does not keep the contract: %v", health)
	}
}

// Behind the Misty GUI's proxy every link must keep the /lazascope prefix,
// or a click would leave LazaScope and land on the GUI.
func TestLinksKeepTheBase(t *testing.T) {
	s := newTest(t, Config{Base: "/lazascope", Watch: func(stop <-chan struct{}, each func(detect.Event)) error { <-stop; return nil },
		Elevate: func(int, string) error { return nil }})
	s.rescan()
	h := s.Handler()
	home := get(h, "GET", "/?t="+testToken, "127.0.0.1:8790", "").Body.String()
	nav := home[strings.Index(home, "<nav"):strings.Index(home, "</nav>")]
	for _, want := range []string{`action="/lazascope/rescan?t=`, `href="/lazascope/live?t=`, `action="/lazascope/elevate?t=`, `href="/lazascope/report.json?t=`} {
		if !strings.Contains(nav, want) {
			t.Errorf("bar lacks %s", want)
		}
	}
	if strings.Contains(nav, `"/rescan`) || strings.Contains(nav, `"/live`) {
		t.Error("bar still has a link without the base")
	}
	if w := get(h, "POST", "/rescan?t="+testToken, "127.0.0.1:8790", ""); !strings.HasPrefix(w.Header().Get("Location"), "/lazascope/?t=") {
		t.Errorf("rescan sends the browser to %q", w.Header().Get("Location"))
	}
	if live := get(h, "GET", "/live?t="+testToken, "127.0.0.1:8790", "").Body.String(); !strings.Contains(live, `b="/lazascope"`) {
		t.Error("live page does not know its base")
	}
	for _, bad := range []string{"lazascope", "/laza scope", "/x/", "/<x>"} {
		if _, err := New(Config{Port: 8790, Token: testToken, Look: demoLook, Base: bad}); err == nil {
			t.Errorf("base %q accepted", bad)
		}
	}
}

func TestLookFailureIsShown(t *testing.T) {
	s := newTest(t, Config{Look: func() (*model.Snapshot, []rules.Finding) { panic("disk gone") }})
	s.rescan()
	body := get(s.Handler(), "GET", "/?t="+testToken, "127.0.0.1:8790", "").Body.String()
	if !strings.Contains(body, "disk gone") {
		t.Errorf("a failed look is not reported: %q", body)
	}
}

func TestElevateWithoutWay(t *testing.T) {
	s := newTest(t, Config{})
	if w := get(s.Handler(), "POST", "/elevate?t="+testToken, "127.0.0.1:8790", ""); w.Code != 409 {
		t.Errorf("elevate with no way: got %d, want 409", w.Code)
	}
}

func TestElevateHandsOver(t *testing.T) {
	var gotPort int
	var gotToken string
	s := newTest(t, Config{Elevate: func(port int, token string) error { gotPort, gotToken = port, token; return nil }})
	w := get(s.Handler(), "POST", "/elevate?t="+testToken, "127.0.0.1:8790", "")
	if w.Code != 200 || gotPort != 8790 || gotToken != testToken {
		t.Fatalf("handover: code %d, port %d, token ok %v", w.Code, gotPort, gotToken == testToken)
	}
	select {
	case <-s.stop:
	case <-time.After(3 * time.Second):
		t.Error("the server did not make room for its copy")
	}
}

func TestLiveStreamsDetections(t *testing.T) {
	ready := make(chan func(detect.Event), 1)
	s := newTest(t, Config{Watch: func(stop <-chan struct{}, each func(detect.Event)) error {
		ready <- each
		<-stop
		return nil
	}})
	go s.watch()
	each := <-ready
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/live/events?t="+testToken, nil)
	req.Host = "127.0.0.1:8790"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	resp.Body.Read(buf) // ": watching"
	each(detect.Event{When: time.Now(), PID: 7, Parent: 1, Name: "powershell.exe", By: "winword.exe",
		Command: "powershell.exe -enc SQBFAFgA"})
	got := make(chan string, 1)
	go func() {
		b := make([]byte, 4096)
		n, _ := io.ReadAtLeast(resp.Body, b, 20)
		got <- string(b[:n])
	}()
	select {
	case line := <-got:
		if !strings.Contains(line, `"name":"powershell.exe"`) || !strings.Contains(line, `"alerts":[{`) {
			t.Errorf("the live stream did not carry the program and its detections: %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Error("nothing arrived on the live stream")
	}
	close(s.stop)
}
