package scamcatcher

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxTemplateBytes = 1 << 20

// A baitSet is one folder of the templates directory: the paths it answers
// (paths.txt) and the variants it picks from at random.
type baitSet struct {
	name     string
	patterns []matcher
	variants []*variant
	// login lists the form fields that hold the username when the folder has
	// a _login.txt; a POST is then reported as a login attempt.
	login      []string
	loginError string
}

var defaultLoginFields = []string{"username", "user", "login", "email", "log"}

type variant struct {
	name        string
	format      string // text, hprof, sqlite, zip, targz
	contentType string
	body        string
	files       []templateFile
}

type templateFile struct {
	name string
	body string
}

//go:generate go run ./internal/gentemplates

// builtinBaits parses the templates compiled into the plugin (templates_gen.go).
func builtinBaits() ([]*baitSet, error) {
	return parseTemplates(builtinTemplates)
}

// loadTemplates reads a templates folder from disk.
func loadTemplates(dir string) ([]*baitSet, error) {
	files, err := readTemplateDir(dir)
	if err != nil {
		return nil, err
	}
	return parseTemplates(files)
}

// readTemplateDir returns every file under dir by its slash-separated path
// relative to dir, the same form as builtinTemplates. Hidden folders at the
// top level are skipped.
func readTemplateDir(dir string) (map[string]string, error) {
	files := map[string]string{}
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			if rel != "." && !strings.Contains(rel, "/") && strings.HasPrefix(info.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Size() > maxTemplateBytes {
			return fmt.Errorf("%s: larger than %d bytes", rel, maxTemplateBytes)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[rel] = strings.ReplaceAll(string(b), "\r\n", "\n")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// parseTemplates turns a set of template files into bait sets: one per
// top-level folder. Files at the top level are ignored.
func parseTemplates(files map[string]string) ([]*baitSet, error) {
	bySet := map[string]map[string]string{}
	for p, body := range files {
		i := strings.IndexByte(p, '/')
		if i <= 0 || strings.HasPrefix(p, ".") {
			continue
		}
		name := p[:i]
		if bySet[name] == nil {
			bySet[name] = map[string]string{}
		}
		bySet[name][p[i+1:]] = body
	}
	names := make([]string, 0, len(bySet))
	for n := range bySet {
		names = append(names, n)
	}
	sort.Strings(names)

	sets := make([]*baitSet, 0, len(names))
	for _, n := range names {
		set, err := parseBaitSet(n, bySet[n])
		if err != nil {
			return nil, err
		}
		sets = append(sets, set)
	}
	return sets, nil
}

func parseBaitSet(name string, files map[string]string) (*baitSet, error) {
	raw, ok := files["paths.txt"]
	if !ok {
		return nil, fmt.Errorf("%s: paths.txt is missing", name)
	}
	set := &baitSet{name: name}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m, ok := parseMatcher(line); ok {
			set.patterns = append(set.patterns, m)
		}
	}
	if len(set.patterns) == 0 {
		return nil, fmt.Errorf("%s: paths.txt has no paths", name)
	}

	if raw, ok := files["_login.txt"]; ok {
		for _, line := range strings.Split(raw, "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				set.login = append(set.login, line)
			}
		}
		if len(set.login) == 0 {
			set.login = defaultLoginFields
		}
		set.loginError = files["_error.html"]
	}

	singles := map[string]string{}
	folders := map[string][]templateFile{}
	for rel, body := range files {
		if j := strings.IndexByte(rel, '/'); j >= 0 {
			folders[rel[:j]] = append(folders[rel[:j]], templateFile{name: rel[j+1:], body: body})
		} else {
			singles[rel] = body
		}
	}
	var names []string
	for n := range singles {
		names = append(names, n)
	}
	for n := range folders {
		if _, dup := singles[n]; !dup {
			names = append(names, n)
		}
	}
	sort.Strings(names)

	for _, n := range names {
		if n == "paths.txt" || strings.HasPrefix(n, "_") || strings.HasPrefix(n, ".") || strings.EqualFold(n, "README.md") {
			continue
		}
		var v *variant
		var err error
		if fs, isDir := folders[n]; isDir {
			v, err = folderVariant(n, fs)
		} else {
			v = fileVariant(n, singles[n])
		}
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", name, n, err)
		}
		set.variants = append(set.variants, v)
	}
	if len(set.variants) == 0 {
		return nil, fmt.Errorf("%s: no templates next to paths.txt", name)
	}
	return set, nil
}

func folderVariant(name string, files []templateFile) (*variant, error) {
	lower := strings.ToLower(name)
	v := &variant{name: name, files: files}
	switch {
	case strings.HasSuffix(lower, ".zip"):
		v.format, v.contentType = "zip", "application/zip"
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		v.format, v.contentType = "targz", "application/gzip"
	default:
		return nil, fmt.Errorf("folders must end in .zip, .tar.gz or .tgz")
	}
	sort.Slice(v.files, func(i, j int) bool { return v.files[i].name < v.files[j].name })
	return v, nil
}

func fileVariant(name, body string) *variant {
	v := &variant{name: name, body: body, format: "text"}
	switch ext := strings.ToLower(filepath.Ext(name)); ext {
	case ".hprof":
		v.format, v.contentType = "hprof", "application/octet-stream"
	case ".sqlite", ".db":
		v.format, v.contentType = "sqlite", "application/octet-stream"
	case ".json", ".tfstate":
		v.contentType = "application/json"
	case ".xml":
		v.contentType = "application/xml; charset=utf-8"
	case ".html", ".htm":
		v.contentType = "text/html; charset=utf-8"
	case ".yml", ".yaml":
		v.contentType = "text/yaml; charset=utf-8"
	case ".sql":
		v.contentType = "application/sql; charset=utf-8"
	default:
		v.contentType = "text/plain; charset=utf-8"
	}
	return v
}

func (s *baitSet) pick() *variant {
	if len(s.variants) == 1 {
		return s.variants[0]
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(s.variants))))
	if err != nil {
		return s.variants[0]
	}
	return s.variants[n.Int64()]
}

func (v *variant) render(b *bait) []byte {
	switch v.format {
	case "hprof":
		return hprof(b.now, strings.Split(b.expand(v.body), "\n"))
	case "sqlite":
		return sqliteLike(b.expand(v.body))
	case "zip":
		return zipFiles(b, v.files)
	case "targz":
		return tarFiles(b, v.files)
	}
	return []byte(b.expand(v.body))
}

// hprof writes an HPROF header followed by one UTF-8 string record per line,
// which is where heapdump scanners look for credentials.
func hprof(now time.Time, lines []string) []byte {
	var buf bytes.Buffer
	buf.WriteString("JAVA PROFILE 1.0.2\x00")
	_ = binary.Write(&buf, binary.BigEndian, uint32(8))
	_ = binary.Write(&buf, binary.BigEndian, uint64(now.UnixMilli()))
	for i, s := range lines {
		if s == "" {
			continue
		}
		buf.WriteByte(0x01)
		_ = binary.Write(&buf, binary.BigEndian, uint32(i))
		_ = binary.Write(&buf, binary.BigEndian, uint32(8+len(s)))
		_ = binary.Write(&buf, binary.BigEndian, uint64(0x7f0000+i*24))
		buf.WriteString(s)
		if i%3 == 2 {
			buf.Write(randomBytes(64))
		}
	}
	buf.Write(randomBytes(4096))
	return buf.Bytes()
}

// sqliteLike puts the text behind a SQLite header, one NUL-separated cell per line.
func sqliteLike(text string) []byte {
	var buf bytes.Buffer
	buf.WriteString("SQLite format 3\x00")
	buf.Write([]byte{0x10, 0x00, 0x01, 0x01, 0x00, 0x40, 0x20, 0x20})
	buf.Write(make([]byte, 76+512))
	for _, line := range strings.Split(text, "\n") {
		buf.WriteString(line)
		buf.Write(make([]byte, 8))
	}
	for buf.Len()%4096 != 0 {
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func zipFiles(b *bait, files []templateFile) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: b.expand(f.name), Method: zip.Deflate, Modified: b.now.Add(-26 * time.Hour)})
		if err != nil {
			continue
		}
		_, _ = w.Write([]byte(b.expand(f.body)))
	}
	_ = zw.Close()
	return buf.Bytes()
}

func tarFiles(b *bait, files []templateFile) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		body := b.expand(f.body)
		_ = tw.WriteHeader(&tar.Header{Name: b.expand(f.name), Mode: 0o640, Size: int64(len(body)), ModTime: b.now.Add(-26 * time.Hour), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}
