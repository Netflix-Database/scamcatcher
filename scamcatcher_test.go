package scamcatcher

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newSink(t *testing.T) (*httptest.Server, chan event) {
	got := make(chan event, 64)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Netdb-Topic-Key") != "secret" {
			t.Errorf("missing topic key, got %q", r.Header.Get("Netdb-Topic-Key"))
		}
		if r.Header.Get("Content-Type") != "application/cloudevents+json" {
			t.Errorf("content type %q", r.Header.Get("Content-Type"))
		}
		var e event
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &e); err != nil {
			t.Errorf("bad body: %v", err)
		}
		got <- e
		w.WriteHeader(http.StatusAccepted)
	}))
	return sink, got
}

func testConfig(eventURL string) *Config {
	cfg := CreateConfig()
	cfg.EventURL = eventURL
	cfg.TopicKey = "secret"
	cfg.TemplatesDir = "templates"
	return cfg
}

func newHandler(t *testing.T, cfg *Config, next http.Handler) http.Handler {
	h, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func wait(t *testing.T, got chan event, path string) event {
	select {
	case e := <-got:
		return e
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: no event reported", path)
	}
	return event{}
}

func TestServesBaitForRequestedPaths(t *testing.T) {
	sink, got := newSink(t)
	defer sink.Close()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Errorf("%s reached the backend", r.URL.Path) })
	h := newHandler(t, testConfig(sink.URL), next)

	paths := []string{
		"/config.xml", "/terraform.tfstate", "/wp-admin/setup-config.php", "/config.php", "/secrets.json",
		"/.git/HEAD", "/.git/config", "/.vscode/sftp.json", "/server.key", "/.bash_history", "/.env",
		"/storage/logs/laravel.log", "/.npmrc", "/.env.production", "/docker-compose.yml", "/phpinfo.php",
		"/actuator/heapdump", "/database.sql", "/dump.sql", "/backup.zip", "/backup.sql", "/backup.tar.gz",
		"/.ssh/id_ed25519", "/.svn/wc.db", "/.ssh/id_rsa", "/api/.env",
	}

	for _, p := range paths {
		req := httptest.NewRequest(http.MethodGet, "http://shop.example.org"+p, nil)
		req.RemoteAddr = "203.0.113.7:51234"
		req.Header.Set("User-Agent", "evil-bot/1.0")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		e := wait(t, got, p)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Errorf("%s: code=%d len=%d", p, rec.Code, rec.Body.Len())
			continue
		}
		if e.SpecVersion != "1.0" || e.ID == "" || e.Time == "" || e.Subject != p || e.Data["ip"] != "203.0.113.7" ||
			e.Type != "netdb.security.http.probe" || e.Data["path"] != p || e.Data["served"] == "" || e.Data["variant"] == "" {
			t.Errorf("%s: unexpected event %+v", p, e)
		}
		if want := "noreply-" + e.Data["canary"] + "@example.org"; e.Data["baitUser"] != want {
			t.Errorf("%s: baitUser %q, want %q", p, e.Data["baitUser"], want)
		}
		if placeholderRe.Match(rec.Body.Bytes()) {
			t.Errorf("%s: unexpanded placeholder in response", p)
		}
	}
}

func TestCanaryAppearsInBait(t *testing.T) {
	sink, got := newSink(t)
	defer sink.Close()
	h := newHandler(t, testConfig(sink.URL), http.NotFoundHandler())

	for i := 0; i < 20; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://shop.example.org/.env", nil))
		e := wait(t, got, "/.env")
		if !strings.Contains(rec.Body.String(), e.Data["baitUser"]) {
			t.Fatalf("variant %s lacks the canary login %q", e.Data["variant"], e.Data["baitUser"])
		}
	}
}

func TestArchivesOpen(t *testing.T) {
	sets, err := loadTemplates("templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range sets {
		for _, v := range set.variants {
			b := newBait("example.org", "")
			body := v.render(b)
			want := b.get("mail_user")
			switch v.format {
			case "zip":
				zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
				if err != nil {
					t.Fatalf("%s: %v", v.name, err)
				}
				if len(zr.File) == 0 {
					t.Fatalf("%s: empty zip", v.name)
				}
				var all []byte
				for _, f := range zr.File {
					r, _ := f.Open()
					c, _ := io.ReadAll(r)
					all = append(all, c...)
				}
				if !bytes.Contains(all, []byte(want)) || bytes.Contains(all, []byte("{{")) {
					t.Errorf("%s: zip content not expanded", v.name)
				}
			case "targz":
				gz, err := gzip.NewReader(bytes.NewReader(body))
				if err != nil {
					t.Fatalf("%s: %v", v.name, err)
				}
				tr := tar.NewReader(gz)
				var all []byte
				for {
					if _, err := tr.Next(); err != nil {
						break
					}
					c, _ := io.ReadAll(tr)
					all = append(all, c...)
				}
				if !bytes.Contains(all, []byte(want)) || bytes.Contains(all, []byte("{{")) {
					t.Errorf("%s: tar content not expanded", v.name)
				}
			case "text":
				if strings.HasSuffix(v.contentType, "json") && !json.Valid(body) {
					t.Errorf("%s/%s: invalid json", set.name, v.name)
				}
			}
		}
	}
}

func TestEveryTemplateUsesKnownPlaceholders(t *testing.T) {
	known := map[string]bool{}
	for _, n := range placeholderNames() {
		known[n] = true
	}
	err := filepath.Walk("templates", func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, m := range placeholderRe.FindAllStringSubmatch(string(b), -1) {
			if !known[m[1]] {
				t.Errorf("%s: unknown placeholder %s", p, m[0])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNamedPlaceholdersAreConsistent(t *testing.T) {
	b := newBait("netdb.at", "")
	out := b.expand("{{db_password}} {{db_password}} {{alnum:8}} {{alnum:8}} {{mail_host}} {{unknown}} {{ago:2d:2006}}")
	parts := strings.Fields(out)
	if parts[0] != parts[1] {
		t.Error("named placeholder should repeat its value")
	}
	if parts[2] == parts[3] || len(parts[2]) != 8 {
		t.Error("generator should produce fresh values of the given size")
	}
	if parts[4] != "smtp.netdb.at" || parts[5] != "{{unknown}}" || len(parts[6]) != 4 {
		t.Errorf("unexpected expansion %q", out)
	}
}

func TestVariantsAreChosen(t *testing.T) {
	sets, err := loadTemplates("templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range sets {
		if set.name != "env" {
			continue
		}
		seen := map[string]bool{}
		for i := 0; i < 200; i++ {
			seen[set.pick().name] = true
		}
		if len(seen) != len(set.variants) || len(seen) < 2 {
			t.Errorf("picked %d of %d variants", len(seen), len(set.variants))
		}
	}
}

func TestOtherMatchesGetStatusCode(t *testing.T) {
	sink, got := newSink(t)
	defer sink.Close()
	h := newHandler(t, testConfig(sink.URL), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached backend") }))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/wp-admin.php", nil))
	wait(t, got, "/wp-admin.php")
	if rec.Code != http.StatusNotFound {
		t.Errorf("got %d", rec.Code)
	}
}

func TestPassesThroughUnmatched(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	for _, p := range []string{"/", "/environment", "/wp-admin.php.bak", "/backup", "/config"} {
		called := false
		h := newHandler(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
		if !called {
			t.Errorf("%s: expected pass-through", p)
		}
	}
}

func TestFakeFilesCanBeDisabled(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.FakeFiles = false
	h := newHandler(t, cfg, http.NotFoundHandler())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://shop.example.org/.env", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "PASSWORD") {
		t.Errorf("got %d %q", rec.Code, rec.Body.String())
	}
}

func TestMissingTemplatesDirFallsBackToBuiltins(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.TemplatesDir = "does-not-exist"
	h := newHandler(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("reached backend") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/wp-admin.php", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("/wp-admin.php: got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.env", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "=") {
		t.Errorf("/.env: got %d", rec.Code)
	}
}

func TestBuiltinTemplatesWithoutTemplatesDir(t *testing.T) {
	cfg := CreateConfig()
	cfg.EventURL = "http://127.0.0.1:1"
	if cfg.TemplatesDir != "" {
		t.Fatalf("templatesDir defaults to %q", cfg.TemplatesDir)
	}
	h := newHandler(t, cfg, http.NotFoundHandler())
	for _, p := range []string{"/.env", "/backup.zip", "/wp-login.php", "/.git/config"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Errorf("%s: got %d", p, rec.Code)
		}
	}
}

func TestBuiltinTemplatesAreCurrent(t *testing.T) {
	disk, err := readTemplateDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	stale := len(disk) != len(builtinTemplates)
	for k, v := range disk {
		if builtinTemplates[k] != v {
			t.Logf("differs: %s", k)
			stale = true
		}
	}
	if stale {
		t.Fatal("templates_gen.go is out of date: run go generate")
	}
	sets, err := builtinBaits()
	if err != nil || len(sets) == 0 {
		t.Fatalf("built-in templates: %d sets, %v", len(sets), err)
	}
}

func TestHeadSendsNoBody(t *testing.T) {
	h := newHandler(t, testConfig("http://127.0.0.1:1"), http.NotFoundHandler())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/.env", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("got %d len=%d", rec.Code, rec.Body.Len())
	}
}

func TestIPHeader(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	cfg.IPHeader = "X-Forwarded-For"
	h := newHandler(t, cfg, http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.1")
	if ip := h.(*ScamCatcher).clientIP(req); ip != "198.51.100.1" {
		t.Errorf("got %q", ip)
	}
}

func TestRequiresEventURL(t *testing.T) {
	if _, err := New(context.Background(), http.NotFoundHandler(), CreateConfig(), "test"); err == nil {
		t.Error("expected error without eventUrl")
	}
}

func TestLoginPagesReportUsernameOnly(t *testing.T) {
	sink, got := newSink(t)
	defer sink.Close()
	h := newHandler(t, testConfig(sink.URL), http.NotFoundHandler())

	cases := []struct{ path, form, user string }{
		{"/wp-login.php", "log=admin&pwd=hunter2&wp-submit=Log+In", "admin"},
		{"/phpMyAdmin/index.php", "pma_username=root&pma_password=hunter2&server=1", "root"},
		{"/administrator/index.php", "username=joe&passwd=hunter2", "joe"},
		{"/admin.php", "email=x%40example.com&password=hunter2", "x@example.com"},
	}
	for _, c := range cases {
		get := httptest.NewRecorder()
		h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, c.path, nil))
		if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "<form") {
			t.Fatalf("%s: GET %d, no form", c.path, get.Code)
		}
		if placeholderRe.MatchString(get.Body.String()) {
			t.Errorf("%s: unexpanded placeholder on GET", c.path)
		}
		if e := wait(t, got, c.path); e.Type != "netdb.security.http.probe" {
			t.Errorf("%s: GET reported as %s", c.path, e.Type)
		}

		req := httptest.NewRequest(http.MethodPost, c.path, strings.NewReader(c.form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<form") {
			t.Fatalf("%s: POST %d", c.path, rec.Code)
		}
		if rec.Body.String() == get.Body.String() || placeholderRe.MatchString(rec.Body.String()) {
			t.Errorf("%s: POST shows no login error", c.path)
		}
		e := wait(t, got, c.path)
		if e.Type != "netdb.security.http.login" || e.Data["user"] != c.user {
			t.Errorf("%s: got type %s user %q", c.path, e.Type, e.Data["user"])
		}
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), "hunter2") || strings.Contains(rec.Body.String(), "hunter2") {
			t.Errorf("%s: password leaked", c.path)
		}
		if e.Data["baitUser"] != "" || e.Data["canary"] != "" {
			t.Errorf("%s: login event carries bait fields", c.path)
		}
	}
}

func TestLoginBodyIsCapped(t *testing.T) {
	sink, got := newSink(t)
	defer sink.Close()
	h := newHandler(t, testConfig(sink.URL), http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodPost, "/wp-login.php", strings.NewReader("log=a&x="+strings.Repeat("y", 64<<10)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if e := wait(t, got, "/wp-login.php"); e.Data["user"] != "" {
		t.Errorf("oversized body still parsed: %q", e.Data["user"])
	}
}
