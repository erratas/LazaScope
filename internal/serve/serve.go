// Package serve shows LazaScope's report as a live web page on this PC
// only, for the Misty OS GUI to embed. It takes looks, streams the live
// watch and can hand over to a copy of itself with more rights. Like the
// rest of LazaScope it reads and changes nothing on the PC.
//
// Every request must carry the token the server printed when it started,
// and must name the server by its loopback address, so that no other web
// page on the PC can drive it or read what it shows.
package serve

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"lazascope/internal/detect"
	"lazascope/internal/model"
	"lazascope/internal/report"
	"lazascope/internal/rules"
	"lazascope/internal/view"
)

// DefaultPort is where the server listens unless told otherwise.
const DefaultPort = 8790

// Look takes one look at the PC and judges it.
type Look func() (*model.Snapshot, []rules.Finding)

// Watch reports every program that starts until stop is closed. Nil means
// this system has no live watch.
type Watch func(stop <-chan struct{}, each func(detect.Event)) error

// Elevate starts a copy of the server with administrator or root rights,
// on the same port and with the same token. It returns once the copy has
// been asked to start; the copy waits for the port to come free.
type Elevate func(port int, token string) error

// Config is what the program that runs the server supplies.
type Config struct {
	Port      int
	Token     string   // empty: a new random one
	Origins   []string // pages allowed to embed and call the server, such as http://127.0.0.1:8800
	Base      string   // path the pages are reached under when a proxy serves them, such as /lazascope; empty at the root
	Version   string
	OS        string // "windows" or "linux"
	Elevated  bool
	Demo      bool
	Look      Look
	Watch     Watch
	Elevate   Elevate // nil: no way to get more rights here
	WaitPort  time.Duration
	Announcer func(line string)
}

// Server is one running LazaScope web server.
type Server struct {
	cfg   Config
	nonce string

	mu      sync.Mutex
	page    []byte // the report, as a web page
	data    []byte // the report, as data
	text    []byte // the report, as plain text
	taken   time.Time
	looking bool
	lookErr string

	watchMu  sync.Mutex
	watchers map[chan []byte]struct{}
	watchErr string

	stop chan struct{}
}

// NewToken makes a token nobody can guess.
func NewToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("could not make a token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// New checks the configuration and prepares a server.
func New(cfg Config) (*Server, error) {
	if cfg.Look == nil {
		return nil, errors.New("no way to take a look was given")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("port %d is not a port: use 1 to 65535", cfg.Port)
	}
	if cfg.Token == "" {
		t, err := NewToken()
		if err != nil {
			return nil, err
		}
		cfg.Token = t
	}
	if len(cfg.Token) < 32 || strings.Trim(cfg.Token, "0123456789abcdef") != "" {
		return nil, errors.New("the token must be at least 32 characters of 0-9 and a-f")
	}
	for _, o := range cfg.Origins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" {
			return nil, fmt.Errorf("%q is not an origin such as http://127.0.0.1:8800", o)
		}
	}
	if cfg.Base != "" && (!strings.HasPrefix(cfg.Base, "/") || strings.HasSuffix(cfg.Base, "/") || strings.Trim(cfg.Base, "/abcdefghijklmnopqrstuvwxyz0123456789-_") != "") {
		return nil, fmt.Errorf("base %q must look like /lazascope: a slash, then letters, digits, - or _", cfg.Base)
	}
	nonce, err := NewToken()
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, nonce: nonce, watchers: map[chan []byte]struct{}{}, stop: make(chan struct{})}, nil
}

// Token is the token every request must carry.
func (s *Server) Token() string { return s.cfg.Token }

// Run listens on the loopback address until ctx ends. It takes the first
// look straight away, so the page has something to show.
func (s *Server) Run(ctx context.Context) error {
	ln, err := s.listen(ctx)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	announce, _ := json.Marshal(map[string]any{
		"url": fmt.Sprintf("http://127.0.0.1:%d/?t=%s", s.cfg.Port, s.cfg.Token), "port": s.cfg.Port,
		"pid": os.Getpid(), "elevated": s.cfg.Elevated, "os": s.cfg.OS, "version": s.cfg.Version,
	})
	if s.cfg.Announcer != nil {
		s.cfg.Announcer(string(announce))
	}
	go s.rescan()
	if s.cfg.Watch != nil {
		go s.watch()
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
	case <-s.stop:
	case err := <-done:
		return err
	}
	shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return srv.Shutdown(shut)
}

// listen takes the port, waiting for it to come free when asked to: a copy
// started with more rights waits for the one it replaces to let go.
func (s *Server) listen(ctx context.Context) (net.Listener, error) {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.cfg.Port))
	deadline := time.Now().Add(s.cfg.WaitPort)
	for {
		ln, err := net.Listen("tcp", address)
		if err == nil {
			return ln, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("could not listen on %s: %w", address, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Handler is every page of the server, behind the checks.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /report.json", s.download("data"))
	mux.HandleFunc("GET /report.txt", s.download("text"))
	mux.HandleFunc("GET /report.html", s.download("page"))
	mux.HandleFunc("POST /rescan", s.postRescan)
	mux.HandleFunc("GET /live", s.livePage)
	mux.HandleFunc("GET /live/events", s.liveEvents)
	mux.HandleFunc("POST /elevate", s.postElevate)
	return s.guard(mux)
}

// guard refuses any request that does not name this server by its loopback
// address, does not carry the token, or comes from a page that is not this
// server or one of the allowed origins. The first stops another site from
// reaching it by a borrowed name; the others stop other pages from using it.
func (s *Server) guard(next http.Handler) http.Handler {
	port := strconv.Itoa(s.cfg.Port)
	hosts := map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true, "[::1]:" + port: true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		ancestors := "'self'"
		for _, o := range s.cfg.Origins {
			ancestors += " " + o
		}
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+s.nonce+
			"'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors "+ancestors)
		if !hosts[r.Host] {
			http.Error(w, "LazaScope answers only to 127.0.0.1:"+port+".", http.StatusMisdirectedRequest)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(s.cfg.Token)) != 1 {
			http.Error(w, "This address needs the token LazaScope printed when it started.", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !s.allowed(origin, port) {
			http.Error(w, "Requests from "+origin+" are not accepted.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowed(origin, port string) bool {
	if origin == "http://127.0.0.1:"+port || origin == "http://localhost:"+port {
		return true
	}
	for _, o := range s.cfg.Origins {
		if strings.EqualFold(o, origin) {
			return true
		}
	}
	return false
}

// rescan takes a new look unless one is already being taken.
func (s *Server) rescan() {
	s.mu.Lock()
	if s.looking {
		s.mu.Unlock()
		return
	}
	s.looking = true
	s.mu.Unlock()

	page, data, text, err := s.take()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.looking = false
	if err != nil {
		s.lookErr = err.Error()
		return
	}
	s.page, s.data, s.text, s.taken, s.lookErr = page, data, text, time.Now(), ""
}

// take runs one look. A look that fails on an error of its own is reported
// on the page, not left to stop the server.
func (s *Server) take() (page, data, text []byte, err error) {
	defer func() {
		if fault := recover(); fault != nil {
			err = fmt.Errorf("the look stopped on an error of its own: %v", fault)
		}
	}()
	snapshot, findings := s.cfg.Look()
	if snapshot == nil {
		return nil, nil, nil, errors.New("the look returned nothing")
	}
	book := view.Build(snapshot, findings)
	return report.HTML(book, s.cfg.Version), report.JSON(book, s.cfg.Version), []byte(report.Text(book, s.cfg.Version)), nil
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	page, looking, lookErr, taken := s.page, s.looking, s.lookErr, s.taken
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if page == nil {
		state := "LazaScope is taking its first look at this PC. This page refreshes by itself."
		if !looking && lookErr != "" {
			state = "The look could not be taken: " + lookErr
		}
		fmt.Fprint(w, s.waitingPage(state, looking))
		return
	}
	marker := []byte("<body>\n")
	i := bytes.Index(page, marker)
	if i < 0 {
		w.Write(page)
		return
	}
	var out bytes.Buffer
	out.Write(page[:i+len(marker)])
	out.WriteString(s.bar(taken, looking, lookErr))
	out.Write(page[i+len(marker):])
	w.Write(out.Bytes())
}

// bar is the strip above the report: when the look was taken, and what can
// be done from here. It uses plain forms and links, no script.
func (s *Server) bar(taken time.Time, looking bool, lookErr string) string {
	t := url.QueryEscape(s.cfg.Token)
	var b strings.Builder
	b.WriteString(`<nav style="position:sticky;top:0;z-index:9;display:flex;flex-wrap:wrap;gap:.6em;align-items:center;padding:.5em .8em;background:#161b2e;color:#dfe6ff;font:13px system-ui,sans-serif;border-bottom:1px solid #2b3352">`)
	fmt.Fprintf(&b, `<b>LazaScope %s</b><span>%s</span>`, html.EscapeString(s.cfg.Version), html.EscapeString(s.state(taken, looking)))
	if lookErr != "" {
		fmt.Fprintf(&b, `<span style="color:#ff8a70">Last look failed: %s</span>`, html.EscapeString(lookErr))
	}
	button := `style="font:inherit;padding:.25em .7em;border-radius:4px;border:1px solid #46507a;background:#232a45;color:#dfe6ff;cursor:pointer"`
	fmt.Fprintf(&b, `<form method="post" action="%s/rescan?t=%s" style="margin:0"><button %s>Look again</button></form>`, s.cfg.Base, t, button)
	if s.cfg.Watch != nil {
		fmt.Fprintf(&b, `<a href="%s/live?t=%s" style="color:#9fc1ff">Watch programs start</a>`, s.cfg.Base, t)
	}
	if !s.cfg.Elevated && s.cfg.Elevate != nil {
		who := "administrator"
		if s.cfg.OS == "linux" {
			who = "root"
		}
		fmt.Fprintf(&b, `<form method="post" action="%s/elevate?t=%s" style="margin:0"><button %s title="Starts LazaScope again with more rights, so it can read what this account may not">Look again as %s</button></form>`, s.cfg.Base, t, button, who)
	}
	fmt.Fprintf(&b, `<span style="margin-left:auto">Save: <a href="%[1]s/report.html?t=%[2]s" style="color:#9fc1ff">page</a> · <a href="%[1]s/report.txt?t=%[2]s" style="color:#9fc1ff">text</a> · <a href="%[1]s/report.json?t=%[2]s" style="color:#9fc1ff">data</a></span>`, s.cfg.Base, t)
	if s.cfg.Demo {
		b.WriteString(`<span style="color:#f0c94a">Made-up PC (--demo)</span>`)
	}
	b.WriteString("</nav>\n")
	return b.String()
}

func (s *Server) state(taken time.Time, looking bool) string {
	switch {
	case looking:
		return "Taking a new look..."
	case taken.IsZero():
		return "No look taken yet."
	}
	rights := "as this account"
	if s.cfg.Elevated {
		rights = "with full rights"
	}
	return "Looked at " + taken.Local().Format("15:04:05") + ", " + rights + "."
}

func (s *Server) waitingPage(state string, refresh bool) string {
	meta := ""
	if refresh {
		meta = `<meta http-equiv="refresh" content="2">`
	}
	return `<!doctype html><html lang="en-GB"><head><meta charset="utf-8">` + meta +
		`<title>LazaScope</title></head><body style="background:#0f1322;color:#dfe6ff;font:15px system-ui,sans-serif;padding:2em"><h1>LazaScope</h1><p>` +
		html.EscapeString(state) + `</p></body></html>`
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	body := map[string]any{"ok": true, "version": s.cfg.Version, "elevated": s.cfg.Elevated, "os": s.cfg.OS,
		"demo": s.cfg.Demo, "looking": s.looking, "live": s.cfg.Watch != nil}
	if !s.taken.IsZero() {
		body["taken"] = s.taken.UTC().Format(time.RFC3339)
	}
	if s.lookErr != "" {
		body["lookError"] = s.lookErr
	}
	s.mu.Unlock()
	s.watchMu.Lock()
	if s.watchErr != "" {
		body["liveError"] = s.watchErr
	}
	s.watchMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(body)
}

func (s *Server) download(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		content := map[string][]byte{"data": s.data, "text": s.text, "page": s.page}[kind]
		s.mu.Unlock()
		if content == nil {
			http.Error(w, "No look has been taken yet.", http.StatusServiceUnavailable)
			return
		}
		name, kindType := "lazascope-report.html", "text/html; charset=utf-8"
		switch kind {
		case "data":
			name, kindType = "lazascope-report.json", "application/json"
		case "text":
			name, kindType = "lazascope-report.txt", "text/plain; charset=utf-8"
		}
		w.Header().Set("Content-Type", kindType)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Write(content)
	}
}

func (s *Server) postRescan(w http.ResponseWriter, r *http.Request) {
	go s.rescan()
	// Give the look a moment to start so the page shows it is under way.
	time.Sleep(150 * time.Millisecond)
	http.Redirect(w, r, s.cfg.Base+"/?t="+url.QueryEscape(s.cfg.Token), http.StatusSeeOther)
}

func (s *Server) postElevate(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Elevated || s.cfg.Elevate == nil {
		http.Error(w, "This copy of LazaScope cannot start one with more rights.", http.StatusConflict)
		return
	}
	if err := s.cfg.Elevate(s.cfg.Port, s.cfg.Token); err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, s.waitingPage("LazaScope could not start with more rights: "+err.Error()+". It keeps running as this account.", false))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, s.handoverPage())
	// Let the page reach the browser, then make room for the copy.
	go func() {
		time.Sleep(time.Second)
		close(s.stop)
	}()
}

// handoverPage waits for the copy with more rights to answer, then goes to it.
func (s *Server) handoverPage() string {
	t, _ := json.Marshal(s.cfg.Token)
	base, _ := json.Marshal(s.cfg.Base)
	return `<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><title>LazaScope</title></head>` +
		`<body style="background:#0f1322;color:#dfe6ff;font:15px system-ui,sans-serif;padding:2em"><h1>LazaScope</h1>` +
		`<p id="s">Starting again with more rights. Confirm the prompt Windows or Linux shows; this page goes on by itself.</p>` +
		`<script nonce="` + s.nonce + `">const t=` + string(t) + `,b=` + string(base) + `;let n=0;const s=document.getElementById("s");` +
		`async function poll(){n++;try{const r=await fetch(b+"/health?t="+t,{cache:"no-store"});const j=await r.json();` +
		`if(j.elevated){location.href=b+"/?t="+t;return}}catch(e){}` +
		`if(n>90){s.textContent="No copy with more rights answered. If the prompt was declined, start LazaScope again from the Misty OS GUI.";return}` +
		`setTimeout(poll,1000)}setTimeout(poll,1500)</script></body></html>`
}

// watch runs the live watch for as long as the server runs, and hands
// every program that starts, with its detections, to each open live page.
func (s *Server) watch() {
	err := s.cfg.Watch(s.stop, func(e detect.Event) {
		line, _ := json.Marshal(liveEvent(e))
		s.watchMu.Lock()
		for c := range s.watchers {
			select {
			case c <- line:
			default: // a page that does not keep up loses rows, not the server
			}
		}
		s.watchMu.Unlock()
	})
	if err != nil {
		s.watchMu.Lock()
		s.watchErr = err.Error()
		s.watchMu.Unlock()
	}
}

type liveAlert struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Attack   []string `json:"attack,omitempty"`
}

type liveRow struct {
	When    string      `json:"when"`
	PID     uint32      `json:"pid"`
	Name    string      `json:"name"`
	By      string      `json:"by"`
	Command string      `json:"command"`
	Path    string      `json:"path"`
	Alerts  []liveAlert `json:"alerts"`
}

func liveEvent(e detect.Event) liveRow {
	row := liveRow{When: e.When.Local().Format("15:04:05"), PID: e.PID, Name: e.Name, By: e.By, Command: e.Command, Path: e.Path, Alerts: []liveAlert{}}
	if row.By == "" {
		row.By = "number " + strconv.Itoa(int(e.Parent))
	}
	for _, a := range detect.Check(e) {
		row.Alerts = append(row.Alerts, liveAlert{ID: a.ID, Title: a.Title, Severity: fmt.Sprint(a.Severity), Attack: a.Attack})
	}
	return row
}

func (s *Server) liveEvents(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Watch == nil {
		http.Error(w, "This system has no live watch.", http.StatusNotFound)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming is not possible here.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	c := make(chan []byte, 64)
	s.watchMu.Lock()
	s.watchers[c] = struct{}{}
	failed := s.watchErr
	s.watchMu.Unlock()
	defer func() {
		s.watchMu.Lock()
		delete(s.watchers, c)
		s.watchMu.Unlock()
	}()
	if failed != "" {
		fmt.Fprintf(w, "event: failed\ndata: %s\n\n", strings.ReplaceAll(failed, "\n", " "))
		flusher.Flush()
		return
	}
	fmt.Fprint(w, ": watching\n\n")
	flusher.Flush()
	keep := time.NewTicker(20 * time.Second)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stop:
			return
		case <-keep.C:
			fmt.Fprint(w, ": still watching\n\n")
		case line := <-c:
			fmt.Fprintf(w, "data: %s\n\n", line)
		}
		flusher.Flush()
	}
}

func (s *Server) livePage(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Watch == nil {
		http.Error(w, "This system has no live watch.", http.StatusNotFound)
		return
	}
	t, _ := json.Marshal(s.cfg.Token)
	base, _ := json.Marshal(s.cfg.Base)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><title>LazaScope: watch programs start</title>
<style>body{background:#0f1322;color:#dfe6ff;font:14px system-ui,sans-serif;margin:0}
nav{display:flex;gap:1em;align-items:center;padding:.5em .8em;background:#161b2e;border-bottom:1px solid #2b3352}
a{color:#9fc1ff}main{padding:.8em}table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:.3em .5em;border-bottom:1px solid #222a44;vertical-align:top}
th{color:#8b95bf;font-weight:500}.cmd{font-family:ui-monospace,monospace;font-size:12px;color:#aeb8dc;word-break:break-all}
tr.alert{background:#3a1a1a}.al{color:#ff8a70;font-weight:600}#s{color:#8b95bf}</style></head>
<body><nav><b>Watch programs start</b><span id="s">Connecting...</span><span id="n"></span>
<a id="back" href="#">Back to the report</a></nav><main>
<p>Every program that starts on this PC, as it starts, checked against LazaScope's detections. Nothing is changed.</p>
<table><thead><tr><th>Time</th><th>Program</th><th>Started by</th><th>Command</th><th>Detections</th></tr></thead><tbody id="rows"></tbody></table></main>
<script nonce="`+s.nonce+`">
const t=`+string(t)+`,b=`+string(base)+`;document.getElementById("back").href=b+"/?t="+encodeURIComponent(t);
const rows=document.getElementById("rows"),st=document.getElementById("s"),cnt=document.getElementById("n");let seen=0,alerts=0;
function cell(tr,text,cls){const td=document.createElement("td");td.textContent=text;if(cls)td.className=cls;tr.appendChild(td);return td}
const es=new EventSource(b+"/live/events?t="+encodeURIComponent(t));
es.onopen=()=>{st.textContent="Watching."};
es.addEventListener("failed",e=>{st.textContent="The live watch could not start: "+e.data;es.close()});
es.onerror=()=>{st.textContent="Connection lost; trying again..."};
es.onmessage=e=>{const r=JSON.parse(e.data);seen++;const tr=document.createElement("tr");
cell(tr,r.when);cell(tr,r.name+" ("+r.pid+")");cell(tr,r.by);cell(tr,r.command||"(command line not given to this account)","cmd");
const d=cell(tr,"");if(r.alerts.length){alerts+=r.alerts.length;tr.className="alert";
for(const a of r.alerts){const p=document.createElement("div");p.className="al";p.textContent="["+a.severity+"] "+a.title+(a.attack&&a.attack.length?" (ATT&CK "+a.attack.join(", ")+")":"");d.appendChild(p)}}
rows.insertBefore(tr,rows.firstChild);while(rows.children.length>500)rows.removeChild(rows.lastChild);
cnt.textContent=seen+" started, "+alerts+" detections"};
</script></body></html>`)
}
