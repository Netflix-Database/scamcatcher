// Package scamcatcher is a Traefik middleware that answers requests for
// well-known secrets and admin paths itself and reports each one to the
// Netdb event stream.
package scamcatcher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the middleware configuration.
type Config struct {
	Paths        []string `json:"paths,omitempty"`
	EventURL     string   `json:"eventUrl,omitempty"`
	TopicKey     string   `json:"topicKey,omitempty"`
	Source       string   `json:"source,omitempty"`
	EventType    string   `json:"eventType,omitempty"`
	LoginType    string   `json:"loginEventType,omitempty"`
	IPHeader     string   `json:"ipHeader,omitempty"`
	StatusCode   int      `json:"statusCode,omitempty"`
	PassThrough  bool     `json:"passThrough,omitempty"`
	TimeoutMs    int      `json:"timeoutMs,omitempty"`
	MaxInFlight  int      `json:"maxInFlight,omitempty"`
	FakeFiles    bool     `json:"fakeFiles,omitempty"`
	BaitDomain   string   `json:"baitDomain,omitempty"`
	BaitMailHost string   `json:"baitMailHost,omitempty"`
	TemplatesDir string   `json:"templatesDir,omitempty"`
}

// CreateConfig returns the default configuration.
func CreateConfig() *Config {
	return &Config{
		Paths:       []string{"/wp-admin.php"},
		Source:      "/traefik/scamcatcher",
		EventType:   "netdb.security.http.probe",
		StatusCode:  http.StatusNotFound,
		TimeoutMs:   3000,
		MaxInFlight: 32,
		FakeFiles:   true,
	}
}

type matcher struct {
	value  string
	prefix bool
	suffix bool
}

func parseMatcher(raw string) (matcher, bool) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" || p == "*" {
		return matcher{}, false
	}
	m := matcher{}
	if strings.HasPrefix(p, "*") {
		m.suffix = true
		p = p[1:]
	}
	if strings.HasSuffix(p, "*") {
		m.prefix = true
		p = p[:len(p)-1]
	}
	m.value = p
	return m, true
}

func (m matcher) exact() bool { return !m.prefix && !m.suffix }

func (m matcher) match(p string) bool {
	switch {
	case m.prefix && m.suffix:
		return strings.Contains(p, m.value)
	case m.prefix:
		return strings.HasPrefix(p, m.value)
	case m.suffix:
		return strings.HasSuffix(p, m.value)
	default:
		return p == m.value
	}
}

// ScamCatcher is the middleware.
type ScamCatcher struct {
	next     http.Handler
	name     string
	matchers []matcher
	baits    []*baitSet
	exact    map[string]*baitSet
	wild     []wildBait
	cfg      *Config
	client   *http.Client
	slots    chan struct{}
}

type wildBait struct {
	m   matcher
	set *baitSet
}

// event is a CloudEvents 1.0 event in the structured JSON format, as the Netdb event bus takes it.
type event struct {
	SpecVersion     string            `json:"specversion"`
	ID              string            `json:"id"`
	Source          string            `json:"source"`
	Type            string            `json:"type"`
	Subject         string            `json:"subject,omitempty"`
	Time            string            `json:"time"`
	DataContentType string            `json:"datacontenttype"`
	Data            map[string]string `json:"data"`
}

// New creates the middleware.
func New(_ context.Context, next http.Handler, cfg *Config, name string) (http.Handler, error) {
	if cfg.EventURL == "" {
		return nil, fmt.Errorf("scamcatcher %s: eventUrl is required", name)
	}
	if cfg.EventType == "" {
		cfg.EventType = "netdb.security.http.probe"
	}
	if cfg.LoginType == "" {
		cfg.LoginType = "netdb.security.http.login"
	}
	if cfg.Source == "" {
		cfg.Source = "/traefik/scamcatcher"
	}
	if cfg.StatusCode == 0 {
		cfg.StatusCode = http.StatusNotFound
	}
	if cfg.TimeoutMs <= 0 {
		cfg.TimeoutMs = 3000
	}
	if cfg.MaxInFlight <= 0 {
		cfg.MaxInFlight = 32
	}

	matchers := make([]matcher, 0, len(cfg.Paths))
	for _, raw := range cfg.Paths {
		if m, ok := parseMatcher(raw); ok {
			matchers = append(matchers, m)
		}
	}

	baits, err := builtinBaits()
	if err != nil {
		fmt.Fprintf(os.Stderr, "scamcatcher %s: built-in templates broken: %v\n", name, err)
	}
	if cfg.TemplatesDir != "" {
		sets, err := loadTemplates(cfg.TemplatesDir)
		if err != nil {
			// A broken templates folder must not take every route down with it.
			fmt.Fprintf(os.Stderr, "scamcatcher %s: templates not loaded from %s, using the built-in ones: %v\n", name, cfg.TemplatesDir, err)
		} else {
			baits = sets
		}
	}

	if len(matchers) == 0 && len(baits) == 0 {
		return nil, fmt.Errorf("scamcatcher %s: no paths and no templates", name)
	}

	exact := make(map[string]*baitSet)
	var wild []wildBait
	for _, set := range baits {
		for _, m := range set.patterns {
			if !m.exact() {
				wild = append(wild, wildBait{m, set})
			} else if _, taken := exact[m.value]; !taken {
				exact[m.value] = set
			}
		}
	}

	return &ScamCatcher{
		next:     next,
		name:     name,
		matchers: matchers,
		baits:    baits,
		exact:    exact,
		wild:     wild,
		cfg:      cfg,
		client:   &http.Client{Timeout: time.Duration(cfg.TimeoutMs) * time.Millisecond},
		slots:    make(chan struct{}, cfg.MaxInFlight),
	}, nil
}

func (s *ScamCatcher) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	p := strings.ToLower(req.URL.Path)
	set := s.findBait(p)
	hit := set != nil
	for _, m := range s.matchers {
		if hit {
			break
		}
		hit = m.match(p)
	}
	if !hit {
		s.next.ServeHTTP(rw, req)
		return
	}

	data := map[string]string{
		"method":    req.Method,
		"host":      clip(req.Host, 255),
		"path":      clip(req.URL.Path, 512),
		"query":     clip(req.URL.RawQuery, 512),
		"userAgent": clip(req.UserAgent(), 512),
		"referer":   clip(req.Referer(), 512),
		"rule":      s.name,
	}

	eventType := s.cfg.EventType
	var contentType string
	var body []byte
	if set != nil && s.cfg.FakeFiles && !s.cfg.PassThrough {
		v := set.pick()
		b := newBait(s.baitDomain(req), s.cfg.BaitMailHost)
		b.values["login_error"] = ""
		data["served"] = set.name
		data["variant"] = v.name
		if set.login != nil && req.Method == http.MethodPost {
			eventType = s.cfg.LoginType
			data["user"] = clip(loginUser(rw, req, set.login), 128)
			b.values["login_error"] = b.expand(set.loginError)
		} else if set.login == nil {
			data["canary"] = b.get("canary")
			data["baitUser"] = b.get("mail_user")
		}
		contentType, body = v.contentType, v.render(b)
	}

	data["ip"] = s.clientIP(req)
	s.report(event{
		SpecVersion:     "1.0",
		ID:              uuid(),
		Source:          s.cfg.Source,
		Type:            eventType,
		Subject:         clip(req.URL.Path, 512),
		Time:            time.Now().UTC().Format(time.RFC3339Nano),
		DataContentType: "application/json",
		Data:            data,
	})

	if body != nil {
		rw.Header().Set("Content-Type", contentType)
		rw.Header().Set("Content-Length", strconv.Itoa(len(body)))
		rw.Header().Set("Cache-Control", "no-store")
		rw.WriteHeader(http.StatusOK)
		if req.Method != http.MethodHead {
			_, _ = rw.Write(body)
		}
		return
	}

	if s.cfg.PassThrough {
		s.next.ServeHTTP(rw, req)
		return
	}
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.WriteHeader(s.cfg.StatusCode)
	_, _ = rw.Write([]byte(http.StatusText(s.cfg.StatusCode)))
}

const maxLoginBody = 16 << 10

// loginUser reads the username from a form POST. Every other field, the
// password included, is dropped without being stored or reported.
func loginUser(rw http.ResponseWriter, req *http.Request, fields []string) string {
	if !strings.HasPrefix(strings.ToLower(req.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		return ""
	}
	raw, err := io.ReadAll(http.MaxBytesReader(rw, req.Body, maxLoginBody))
	if err != nil {
		return ""
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil {
		return ""
	}
	for _, f := range fields {
		if u := strings.TrimSpace(form.Get(f)); u != "" {
			return u
		}
	}
	return ""
}

// findBait returns the bait folder for a path; exact paths win over wildcards.
func (s *ScamCatcher) findBait(p string) *baitSet {
	if set, ok := s.exact[p]; ok {
		return set
	}
	for _, w := range s.wild {
		if w.m.match(p) {
			return w.set
		}
	}
	return nil
}

func (s *ScamCatcher) baitDomain(req *http.Request) string {
	if s.cfg.BaitDomain != "" {
		return s.cfg.BaitDomain
	}
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	if parts := strings.Split(host, "."); len(parts) > 2 {
		host = strings.Join(parts[len(parts)-2:], ".")
	}
	if host == "" || net.ParseIP(host) != nil {
		return "example.com"
	}
	return host
}

func (s *ScamCatcher) clientIP(req *http.Request) string {
	if s.cfg.IPHeader != "" {
		if v := strings.TrimSpace(req.Header.Get(s.cfg.IPHeader)); v != "" {
			if i := strings.Index(v, ","); i >= 0 {
				v = strings.TrimSpace(v[:i])
			}
			return clip(v, 64)
		}
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return clip(req.RemoteAddr, 64)
	}
	return host
}

func (s *ScamCatcher) report(e event) {
	select {
	case s.slots <- struct{}{}:
	default:
		return
	}

	body, err := json.Marshal(e)
	if err != nil {
		<-s.slots
		return
	}

	go func() {
		defer func() { <-s.slots }()
		req, err := http.NewRequest(http.MethodPost, s.cfg.EventURL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/cloudevents+json")
		if s.cfg.TopicKey != "" {
			req.Header.Set("Netdb-Topic-Key", s.cfg.TopicKey)
		}
		res, err := s.client.Do(req)
		if err != nil {
			return
		}
		_ = res.Body.Close()
	}()
}

func clip(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}
