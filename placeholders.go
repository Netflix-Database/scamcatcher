package scamcatcher

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	upperDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alnum       = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	bcryptChars = alnum + "./"
	djangoChars = "abcdefghijklmnopqrstuvwxyz0123456789!@#%^&*(-_=+)"
)

// {{name}} or {{name:arg:arg}}. Anything else in braces is left alone.
var placeholderRe = regexp.MustCompile(`\{\{\s*([a-z_0-9]+)((?::[^:{}\s]*)*)\s*\}\}`)

// bait holds the fake secrets for one request. A named placeholder gets the
// same value everywhere it appears in the response; the mail login carries the
// canary id, the one value a bot can later try against our own SMTP server.
type bait struct {
	values map[string]string
	now    time.Time
}

// named placeholders are generated on first use and then reused.
var named map[string]func(b *bait) string

func init() {
	named = map[string]func(b *bait) string{
		"canary":           func(b *bait) string { return randomHex(4) },
		"mail_user":        func(b *bait) string { return "noreply-" + b.get("canary") + "@" + b.get("domain") },
		"mail_password":    func(b *bait) string { return randomFrom(alnum, 20) },
		"db_host":          func(b *bait) string { return "db-primary.internal" },
		"db_name":          func(b *bait) string { return b.get("app") + "_prod" },
		"db_user":          func(b *bait) string { return b.get("app") + "_app" },
		"db_password":      func(b *bait) string { return randomFrom(alnum, 24) },
		"db_root_password": func(b *bait) string { return randomFrom(alnum, 24) },
		"redis_password":   func(b *bait) string { return randomFrom(alnum, 32) },
		"aws_access_key":   func(b *bait) string { return "AKIA" + randomFrom(upperDigits, 16) },
		"aws_secret_key":   func(b *bait) string { return randomFrom(alnum, 40) },
		"stripe_pk":        func(b *bait) string { return "pk_live_" + randomFrom(alnum, 48) },
		"stripe_sk":        func(b *bait) string { return "sk_live_" + randomFrom(alnum, 48) },
		"jwt_secret":       func(b *bait) string { return randomHex(32) },
		"app_key":          func(b *bait) string { return "base64:" + randomB64(32) },
		"secret_key":       func(b *bait) string { return "django-insecure-" + randomFrom(djangoChars, 50) },
		"npm_token":        func(b *bait) string { return "npm_" + randomFrom(alnum, 36) },
		"github_token":     func(b *bait) string { return "ghp_" + randomFrom(alnum, 36) },
		"deploy_password":  func(b *bait) string { return randomFrom(alnum, 16) },
		"internal_ip":      func(b *bait) string { r := randomBytes(2); return fmt.Sprintf("10.0.%d.%d", r[0]%8, 2+r[1]%250) },
		"ssh_rsa_key":      func(b *bait) string { return opensshKey("ssh-rsa", 1760) },
		"ssh_ed25519_key":  func(b *bait) string { return opensshKey("ssh-ed25519", 320) },
		"tls_key":          func(b *bait) string { return tlsKey() },
		"now":              func(b *bait) string { return b.now.Format("2006-01-02 15:04:05") },
		"date":             func(b *bait) string { return b.now.Format("2006-01-02") },
		"year":             func(b *bait) string { return b.now.Format("2006") },
		"timestamp":        func(b *bait) string { return strconv.FormatInt(b.now.Unix(), 10) },
		"uuid":             func(b *bait) string { return uuid() },
	}
}

// generators take arguments and produce a fresh value every time.
var generators = map[string]func(b *bait, args []string) (string, bool){
	"alnum": func(b *bait, a []string) (string, bool) {
		return sized(a, 24, func(n int) string { return randomFrom(alnum, n) })
	},
	"hex":    func(b *bait, a []string) (string, bool) { return sized(a, 16, randomHex) },
	"base64": func(b *bait, a []string) (string, bool) { return sized(a, 32, randomB64) },
	"digits": func(b *bait, a []string) (string, bool) {
		return sized(a, 6, func(n int) string { return randomFrom("0123456789", n) })
	},
	"bcrypt":   func(b *bait, a []string) (string, bool) { return "$2y$10$" + randomFrom(bcryptChars, 53), true },
	"new_uuid": func(b *bait, a []string) (string, bool) { return uuid(), true },
	// {{ago:36h}}, {{ago:90d}} or with a Go time layout: {{ago:2d:02/Jan/2006}}
	"ago": func(b *bait, a []string) (string, bool) {
		if len(a) == 0 {
			return "", false
		}
		d, ok := parseAgo(a[0])
		if !ok {
			return "", false
		}
		layout := "2006-01-02 15:04:05"
		if len(a) > 1 && a[1] != "" {
			layout = strings.Join(a[1:], ":")
		}
		return b.now.Add(-d).Format(layout), true
	},
}

// placeholderNames lists every placeholder a template may use.
func placeholderNames() []string {
	names := []string{"domain", "app", "mail_host", "login_error"}
	for n := range named {
		names = append(names, n)
	}
	for n := range generators {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func newBait(domain, mailHost string) *bait {
	if mailHost == "" {
		mailHost = "smtp." + domain
	}
	return &bait{
		values: map[string]string{
			"domain":    domain,
			"app":       strings.SplitN(domain, ".", 2)[0],
			"mail_host": mailHost,
		},
		now: time.Now().UTC(),
	}
}

func (b *bait) get(name string) string {
	if v, ok := b.values[name]; ok {
		return v
	}
	gen, ok := named[name]
	if !ok {
		return ""
	}
	v := gen(b)
	b.values[name] = v
	return v
}

func (b *bait) expand(s string) string {
	return placeholderRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := placeholderRe.FindStringSubmatch(m)
		name := parts[1]
		var args []string
		if parts[2] != "" {
			args = strings.Split(parts[2][1:], ":")
		}
		if gen, ok := generators[name]; ok {
			if v, ok := gen(b, args); ok {
				return v
			}
			return m
		}
		if _, ok := b.values[name]; ok || named[name] != nil {
			return b.get(name)
		}
		return m
	})
}

func sized(args []string, def int, f func(int) string) (string, bool) {
	n := def
	if len(args) > 0 {
		v, err := strconv.Atoi(args[0])
		if err != nil || v < 1 || v > 4096 {
			return "", false
		}
		n = v
	}
	return f(n), true
}

func parseAgo(s string) (time.Duration, bool) {
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0, false
		}
		return time.Duration(days) * 24 * time.Hour, true
	}
	d, err := time.ParseDuration(s)
	return d, err == nil
}

func opensshKey(keyType string, n int) string {
	head := "openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none\x00\x00\x00\x00\x00\x00\x00\x01" +
		string([]byte{0, 0, byte(n >> 8), byte(n)}) + string([]byte{0, 0, 0, byte(len(keyType))}) + keyType
	return pem("OPENSSH PRIVATE KEY", append([]byte(head), randomBytes(n)...), 70)
}

func tlsKey() string {
	header, _ := hex.DecodeString("308204bd020100300d06092a864886f70d0101010500048204a7")
	return pem("PRIVATE KEY", append(header, randomBytes(1191)...), 64)
}

func pem(label string, der []byte, width int) string {
	enc := base64.StdEncoding.EncodeToString(der)
	var sb strings.Builder
	sb.WriteString("-----BEGIN " + label + "-----\n")
	for len(enc) > width {
		sb.WriteString(enc[:width] + "\n")
		enc = enc[width:]
	}
	sb.WriteString(enc + "\n-----END " + label + "-----")
	return sb.String()
}

func uuid() string {
	b := randomBytes(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func randomBytes(n int) []byte {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return buf
}

func randomFrom(alphabet string, n int) string {
	buf := randomBytes(n)
	out := make([]byte, n)
	for i, c := range buf {
		out[i] = alphabet[int(c)%len(alphabet)]
	}
	return string(out)
}

func randomHex(n int) string {
	return hex.EncodeToString(randomBytes(n))
}

func randomB64(n int) string {
	return base64.StdEncoding.EncodeToString(randomBytes(n))
}
