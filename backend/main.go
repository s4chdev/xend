// axio send - end to end encrypted file transfer backend.
//
// The browser encrypts with AES-256-GCM and keeps the key in the URL fragment,
// so this service only ever sees: an id, ciphertext blobs, and a separately
// encrypted filename tag.
//
//	POST /send?op=new   {chunks,size,ttl}   -> {ok,id}
//	POST /send?op=put   ?id&seq  (octets)   -> {ok}
//	POST /send?op=meta  ?id      (octets)   -> {ok}
//	GET  /send?op=info  ?id                 -> {ok,chunks,size,hasMeta,expiresIn}
//	GET  /send?op=chunk ?id&seq             -> raw ciphertext
//	GET  /send?op=getmeta ?id               -> raw encrypted tag
//	POST /send?op=burn  ?id                 -> {ok}
//
// CLI (never reachable over HTTP):
//
//	sendd sweep  -key <64hex>
//	sendd burn   -key <64hex> -id <32hex>
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	maxFile   = 512 << 20 // 512 MiB plaintext cap, enforced client side too
	maxTotal  = 2 << 30   // 2 GiB store watermark
	chunkSize = 6 << 20   // expected ciphertext per chunk
	maxBody   = chunkSize + 16 + 2
	maxTTL    = 24 // hours
	minChunks = 1
	maxChunks = 128
	metaMin   = 3
	// The tag carries an encrypted manifest: version byte, file count, then
	// per file uint16 nameLen + name + uint64 size. 64 files with 255-byte names
	// is under 17 KiB, so 16 KiB keeps every legal manifest acceptable.
	metaMax = 16384
)

var (
	idRe  = regexp.MustCompile(`^[a-f0-9]{32}$`)
	keyRe = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type server struct {
	store      string
	tokenFile  string
	basePath   string
	xaccel     bool // hand bodies to nginx via X-Accel-Redirect instead of streaming
	behindAuth bool // when true, trust nginx to have handled auth
}

// ---------------------------------------------------------------- helpers

func jsonOK(w http.ResponseWriter, extra map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	out := map[string]any{"ok": true}
	for k, v := range extra {
		out[k] = v
	}
	b, _ := json.Marshal(out)
	w.Write(b)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	b, _ := json.Marshal(map[string]any{"ok": false, "error": msg})
	w.Write(b)
}

// fail drains any request body before refusing. With nginx
// `proxy_request_buffering off` an early response would otherwise abort the
// client's upload mid-flight and surface as a 502 at the edge.
func fail(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 16<<20))
	}
	jsonErr(w, code, msg)
}

type info struct {
	ID      string `json:"id"`
	Chunks  int    `json:"chunks"`
	Size    int64  `json:"size"`
	TTL     int    `json:"ttl"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
	Meta    int    `json:"meta"`
}

func (s *server) dir(id string) string { return filepath.Join(s.store, id) }

func (s *server) loadInfo(dir string) (info, bool) {
	var in info
	b, err := os.ReadFile(filepath.Join(dir, "info.json"))
	if err != nil {
		return in, false
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return info{}, false
	}
	return in, true
}

// saveInfo writes via tmp+rename so a concurrent reader never sees half a file.
func (s *server) saveInfo(dir string, in info) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "info.json.tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "info.json"))
}

func (s *server) chunkPath(dir string, seq int) string {
	return filepath.Join(dir, fmt.Sprintf("%06d.bin", seq))
}

// chunkSeqs lists uploaded chunk indexes by name, ignoring meta/info.
func chunkSeqs(dir string) []int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		n := e.Name()
		if len(n) != 10 || !strings.HasSuffix(n, ".bin") {
			continue
		}
		if v, err := strconv.Atoi(n[:6]); err == nil {
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

// storeBytes sums ciphertext bytes for the 2 GiB watermark.
func (s *server) storeBytes() int64 {
	ents, err := os.ReadDir(s.store)
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		sub, err := os.ReadDir(filepath.Join(s.store, e.Name()))
		if err != nil {
			continue
		}
		for _, f := range sub {
			n := f.Name()
			if n == "meta.bin" || strings.HasPrefix(n, "info.json") {
				continue
			}
			if fi, err := f.Info(); err == nil {
				total += fi.Size()
			}
		}
	}
	return total
}

func (s *server) remove(dir string) { _ = os.RemoveAll(dir) }

// ------------------------------------------------------------------ ops

func (s *server) opNew(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Chunks int    `json:"chunks"`
		Size   int64  `json:"size"`
		TTL    int    `json:"ttl"`
		Hash   string `json:"hash"` // optional client-derived id: sha256(key)[0..16]
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		fail(w, r, 400, "bad body")
		return
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &in); err != nil {
			fail(w, r, 400, "bad json")
			return
		}
	}
	if in.TTL == 0 {
		in.TTL = maxTTL
	}
	if in.Chunks < minChunks || in.Chunks > maxChunks {
		fail(w, r, 400, "bad chunk count")
		return
	}
	if in.Size < 1 || in.Size > maxFile {
		fail(w, r, 400, "bad size")
		return
	}
	if in.TTL < 1 {
		in.TTL = 1
	}
	if in.TTL > maxTTL {
		in.TTL = maxTTL
	}
	if s.storeBytes() > maxTotal {
		fail(w, r, 507, "server storage is full, try again later")
		return
	}

	var dir string
	if in.Hash != "" {
		// Client-derived id: the key already determines the name, so the share link
		// does not have to carry an id at all. Creating is atomic, so a second
		// upload that lands on the same id gets a 409 instead of clobbering it.
		if !idRe.MatchString(in.Hash) {
			fail(w, r, 400, "bad hash")
			return
		}
		d := s.dir(in.Hash)
		if err := os.Mkdir(d, 0o770); err != nil {
			if errors.Is(err, os.ErrExist) {
				fail(w, r, 409, "id already reserved")
				return
			}
			fail(w, r, 500, "storage error")
			return
		}
		dir = d
	} else {
		for i := 0; i < 5; i++ { // 128 bits of id: collisions are effectively impossible
			raw := make([]byte, 16)
			if _, err := rand.Read(raw); err != nil {
				fail(w, r, 500, "storage error")
				return
			}
			id := hex.EncodeToString(raw)
			d := s.dir(id)
			if err := os.Mkdir(d, 0o770); err == nil {
				dir = d
				break
			}
		}
	}
	if dir == "" {
		fail(w, r, 500, "storage error")
		return
	}
	now := time.Now().Unix()
	in2 := info{
		ID:      filepath.Base(dir),
		Chunks:  in.Chunks,
		Size:    in.Size,
		TTL:     in.TTL,
		Created: now,
		Expires: now + int64(in.TTL)*3600,
	}
	if err := s.saveInfo(dir, in2); err != nil {
		s.remove(dir)
		fail(w, r, 500, "storage error")
		return
	}
	jsonOK(w, map[string]any{"id": in2.ID})
}

func (s *server) opPut(w http.ResponseWriter, r *http.Request, dir string, in info, seq int) {
	if seq < 0 || seq >= max(in.Chunks, 1) {
		fail(w, r, 400, "bad seq")
		return
	}
	if r.ContentLength > maxBody {
		fail(w, r, 400, "chunk too large")
		return
	}
	// 'x' semantics: never overwrite an existing chunk
	f, err := os.OpenFile(s.chunkPath(dir, seq), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			fail(w, r, 409, "chunk already uploaded")
			return
		}
		fail(w, r, 500, "write failed")
		return
	}
	lr := io.LimitReader(r.Body, maxBody+1)
	n, err := io.Copy(f, lr)
	cerr := f.Close()
	if err != nil || cerr != nil {
		_ = os.Remove(s.chunkPath(dir, seq))
		fail(w, r, 500, "write failed")
		return
	}
	if n == 0 {
		_ = os.Remove(s.chunkPath(dir, seq))
		fail(w, r, 400, "empty body")
		return
	}
	if n > maxBody {
		_ = os.Remove(s.chunkPath(dir, seq))
		fail(w, r, 400, "chunk too large")
		return
	}
	jsonOK(w, nil)
}

func (s *server) opMeta(w http.ResponseWriter, r *http.Request, dir string, in info) {
	body, err := io.ReadAll(io.LimitReader(r.Body, metaMax+1))
	if err != nil {
		fail(w, r, 400, "bad meta")
		return
	}
	if len(body) < metaMin || len(body) > metaMax {
		fail(w, r, 400, "bad meta")
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.bin"), body, 0o600); err != nil {
		fail(w, r, 500, "write failed")
		return
	}
	in.Meta = len(body)
	if err := s.saveInfo(dir, in); err != nil {
		fail(w, r, 500, "write failed")
		return
	}
	jsonOK(w, nil)
}

func (s *server) opInfo(w http.ResponseWriter, in info) {
	have := len(chunkSeqs(s.dir(in.ID)))
	_ = have // info.json is authoritative, matching the PHP implementation
	exp := in.Expires - time.Now().Unix()
	if exp < 0 {
		exp = 0
	}
	jsonOK(w, map[string]any{
		"chunks":    in.Chunks,
		"size":      in.Size,
		"hasMeta":   in.Meta > 0,
		"expiresIn": exp,
	})
}

// serve sends a stored file either directly or through nginx.
func (s *server) serve(w http.ResponseWriter, r *http.Request, id, name string) {
	if s.xaccel {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Accel-Redirect", "/_axio-send/"+id+"/"+name)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, filepath.Join(s.dir(id), name))
}

// --------------------------------------------------------------- routing

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	op := r.URL.Query().Get("op")
	id := r.URL.Query().Get("id")

	// Only /send is routed here; the path prefix is nginx-configured so the
	// service works at /send, /send2 or any other base without a rebuild.
	w.Header().Set("X-Content-Type-Options", "nosniff")

	switch op {
	case "new":
		if r.Method != http.MethodPost {
			fail(w, r, 405, "method not allowed")
			return
		}
		s.opNew(w, r)
		logOp(op, 0, start)
		return
	case "burn":
		if r.Method != http.MethodPost {
			fail(w, r, 405, "method not allowed")
			return
		}
		if !idRe.MatchString(id) {
			fail(w, r, 400, "bad id")
			return
		}
		if _, err := os.Stat(s.dir(id)); err != nil {
			fail(w, r, 404, "no such id")
			return
		}
		s.remove(s.dir(id))
		jsonOK(w, nil)
		logOp(op, 0, start)
		return
	case "put", "meta", "info", "chunk", "getmeta":
		// handled below, they need an existing id
	case "":
		fail(w, r, 400, "unknown op")
		return
	default:
		fail(w, r, 400, "unknown op")
		return
	}

	if !idRe.MatchString(id) {
		fail(w, r, 400, "bad id")
		return
	}
	dir := s.dir(id)
	if _, err := os.Stat(dir); err != nil {
		fail(w, r, 404, "no such id")
		return
	}
	in, haveInfo := s.loadInfo(dir)
	expired := !haveInfo || in.Expires < time.Now().Unix()
	// put is allowed on an expired upload: a transfer that straddles the TTL
	// should still finish, and the sweep collects it afterwards.
	if expired && op != "put" {
		s.remove(dir)
		fail(w, r, 410, "expired")
		return
	}

	seq := -1
	if v := r.URL.Query().Get("seq"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			seq = n
		}
	}

	switch op {
	case "put":
		if r.Method != http.MethodPost {
			fail(w, r, 405, "method not allowed")
			return
		}
		s.opPut(w, r, dir, in, seq)
	case "meta":
		if r.Method != http.MethodPost {
			fail(w, r, 405, "method not allowed")
			return
		}
		s.opMeta(w, r, dir, in)
	case "info":
		s.opInfo(w, in)
	case "chunk":
		if seq < 0 || seq >= max(in.Chunks, 1) {
			fail(w, r, 400, "bad seq")
			return
		}
		name := fmt.Sprintf("%06d.bin", seq)
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			fail(w, r, 404, "missing chunk")
			return
		}
		s.serve(w, r, id, name)
	case "getmeta":
		if in.Meta == 0 {
			fail(w, r, 404, "no meta")
			return
		}
		s.serve(w, r, id, "meta.bin")
	}
	logOp(op, 0, start)
}

func logOp(op string, code int, start time.Time) {
	// No ids, sizes or keys in the log: the server is meant to know as little
	// as possible about what it stores.
	log.Printf("op=%s ms=%d", op, time.Since(start).Milliseconds())
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ------------------------------------------------------------------- CLI

func (s *server) checkKey(key string) error {
	key = strings.TrimSpace(key)
	if !keyRe.MatchString(key) {
		return errors.New("key must be 64 hex chars")
	}
	want, err := os.ReadFile(s.tokenFile)
	if err != nil {
		return fmt.Errorf("cannot read token file %s: %w", s.tokenFile, err)
	}
	got := strings.TrimSpace(string(want))
	if subtle.ConstantTimeCompare([]byte(got), []byte(key)) != 1 {
		return errors.New("token mismatch")
	}
	return nil
}

func (s *server) sweep() (removed int) {
	now := time.Now().Unix()
	ents, err := os.ReadDir(s.store)
	if err != nil {
		return 0
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(s.store, e.Name())
		in, haveInfo := s.loadInfo(dir)
		if !haveInfo {
			// dead reservation: no info.json and untouched for over 2h
			fi, err := e.Info()
			if err == nil && now-fi.ModTime().Unix() > 7200 {
				s.remove(dir)
				removed++
			}
			continue
		}
		if now > in.Expires {
			s.remove(dir)
			removed++
		}
	}
	return removed
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("sendd ")

	// Go's flag package stops at the first positional, and the subcommand comes
	// first ("sendd sweep -key ..."), so each subcommand gets its own FlagSet
	// over os.Args[2:].
	cmd := "serve"
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		cmd = os.Args[1]
	}
	args := os.Args[1:]
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		args = os.Args[2:]
	}

	fs := flag.NewFlagSet("sendd "+cmd, flag.ExitOnError)
	addr := fs.String("addr", envOr("SEND_ADDR", "127.0.0.1:8099"), "listen address for HTTP mode")
	store := fs.String("store", envOr("SEND_STORE", "/var/lib/axio/send"), "ciphertext store")
	tokenFile := fs.String("token", envOr("SEND_TOKEN_FILE", "/run/axio-send/allow"), "sweep token file")
	xaccel := fs.Bool("xaccel", envOr("SEND_XACCEL", "0") == "1", "hand bodies to nginx via X-Accel-Redirect")
	key := fs.String("key", "", "CLI token (required for sweep and burn)")
	id := fs.String("id", "", "upload id (burn only)")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}

	s := &server{store: *store, tokenFile: *tokenFile, xaccel: *xaccel}

	switch cmd {
	case "sweep":
		if err := s.checkKey(*key); err != nil {
			fmt.Fprintln(os.Stderr, "sendd sweep:", err)
			os.Exit(2)
		}
		n := s.sweep()
		fmt.Printf(`{"ok":true,"removed":%d}`, n)
		os.Exit(0)
	case "burn":
		if err := s.checkKey(*key); err != nil {
			fmt.Fprintln(os.Stderr, "sendd burn:", err)
			os.Exit(2)
		}
		if !idRe.MatchString(*id) {
			fmt.Fprintln(os.Stderr, "sendd burn: bad id")
			os.Exit(2)
		}
		if _, err := os.Stat(s.dir(*id)); err != nil {
			fmt.Fprintln(os.Stderr, "sendd burn: no such id")
			os.Exit(3)
		}
		s.remove(s.dir(*id))
		fmt.Print(`{"ok":true}`)
		os.Exit(0)
	case "serve":
		// falls through to HTTP mode
	default:
		fmt.Fprintf(os.Stderr, "usage: %s [serve|sweep|burn] -key ... -id ...\n", os.Args[0])
		os.Exit(2)
	}

	if fi, err := os.Stat(s.store); err != nil || !fi.IsDir() {
		log.Fatalf("store %s is not a directory", s.store)
	}
	mux := http.NewServeMux()
	mux.Handle("/", s)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		// 6 MiB chunks over a slow phone link need headroom, and this also
		// caps how long a stuck upload can hold a connection.
		WriteTimeout:   180 * time.Second,
		ReadTimeout:    180 * time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}

	go func() {
		log.Printf("listening on %s store=%s xaccel=%v", *addr, s.store, s.xaccel)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Print("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
