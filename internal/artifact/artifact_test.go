package artifact_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
)

func sha256Digest(b []byte) artifact.Digest {
	sum := sha256.Sum256(b)
	return artifact.Digest{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])}
}

func sri(b []byte, algo string) string {
	switch algo {
	case "sha512":
		sum := sha512.Sum512(b)
		return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	default:
		sum := sha256.Sum256(b)
		return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
	}
}

func TestDigestParsing(t *testing.T) {
	good := sha256Digest([]byte("payload"))
	d, err := artifact.ParseDigest(good.String())
	if err != nil || d != good {
		t.Fatalf("round trip failed: %+v %v", d, err)
	}
	if _, err := artifact.ParseDigest("sha256:" + strings.Repeat("g", 64)); err == nil {
		t.Fatal("expected non-hex digest rejection")
	}
	if _, err := artifact.ParseDigest("sha256:" + strings.Repeat("a", 63)); err == nil {
		t.Fatal("expected wrong-length digest rejection")
	}
	if _, err := artifact.ParseDigest("md5:d41d8cd98f00b204e9800998ecf8427e"); !errors.Is(err, artifact.ErrUnsupportedDigest) {
		t.Fatalf("expected unsupported algorithm, got %v", err)
	}
	if _, err := artifact.ParseDigest(""); !errors.Is(err, artifact.ErrMalformedDigest) {
		t.Fatalf("expected malformed digest, got %v", err)
	}
}

func TestSRIParsingAndStrongestWins(t *testing.T) {
	payload := []byte("sri payload")
	value := sri(payload, "sha512") + " " + sri(payload, "sha256")
	digests, err := artifact.ParseSRI(value)
	if err != nil || len(digests) != 2 {
		t.Fatalf("parse SRI: %v %d", err, len(digests))
	}
	if _, err := artifact.VerifyReader(bytes.NewReader(payload), artifact.Expected{Digests: digests}); err != nil {
		t.Fatalf("verify SRI: %v", err)
	}
	// A correct sha256 with a wrong sha512 must fail: the strongest algorithm decides.
	wrong512 := artifact.Digest{Algorithm: "sha512", Hex: strings.Repeat("0", 128)}
	_, err = artifact.VerifyReader(bytes.NewReader(payload), artifact.Expected{Digests: []artifact.Digest{wrong512, sha256Digest(payload)}})
	if !errors.Is(err, artifact.ErrDigestMismatch) {
		t.Fatalf("expected strongest-algorithm mismatch, got %v", err)
	}
	if _, err := artifact.ParseSRI("sha256-!!notbase64!!"); err == nil {
		t.Fatal("expected malformed SRI rejection")
	}
	if _, err := artifact.ParseSRI("sha1-" + base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected wrong-length SRI digest rejection")
	}
	if _, err := artifact.ParseSRI(""); err == nil {
		t.Fatal("expected empty SRI rejection")
	}
}

func TestVerifyReaderEnforcesIntegrityAndBounds(t *testing.T) {
	payload := []byte("exact artifact bytes")
	exp := artifact.Expected{Digests: []artifact.Digest{sha256Digest(payload)}, Size: int64(len(payload))}

	res, err := artifact.VerifyReader(bytes.NewReader(payload), exp)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.Size != int64(len(payload)) || res.Digests["sha256"] != exp.Digests[0].Hex {
		t.Fatalf("unexpected result: %+v", res)
	}

	if _, err := artifact.VerifyReader(bytes.NewReader(payload), artifact.Expected{}); !errors.Is(err, artifact.ErrNoExpectedDigest) {
		t.Fatalf("expected ErrNoExpectedDigest, got %v", err)
	}
	if _, err := artifact.VerifyReader(bytes.NewReader(payload), artifact.Expected{Digests: exp.Digests, Size: 3}); !errors.Is(err, artifact.ErrSizeMismatch) {
		t.Fatalf("expected size mismatch, got %v", err)
	}
	if _, err := artifact.VerifyReader(bytes.NewReader(append(payload, 'x')), exp); !errors.Is(err, artifact.ErrSizeMismatch) {
		t.Fatalf("expected truncation/extension detection, got %v", err)
	}
	if _, err := artifact.VerifyReader(bytes.NewReader(payload), artifact.Expected{Digests: exp.Digests, MaxBytes: 4}); !errors.Is(err, artifact.ErrTooLarge) {
		t.Fatalf("expected size-bound failure, got %v", err)
	}
	if _, err := artifact.VerifyReader(bytes.NewReader(nil), exp); !errors.Is(err, artifact.ErrArtifactEmpty) {
		t.Fatalf("expected empty artifact rejection, got %v", err)
	}
	tampered := bytes.Replace(payload, []byte("exact"), []byte("evilt"), 1)
	if _, err := artifact.VerifyReader(bytes.NewReader(tampered), exp); !errors.Is(err, artifact.ErrDigestMismatch) {
		t.Fatalf("expected digest mismatch, got %v", err)
	}
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestVerifyReaderPropagatesReadErrors(t *testing.T) {
	boom := errors.New("read boom")
	_, err := artifact.VerifyReader(failingReader{err: boom}, artifact.Expected{Digests: []artifact.Digest{sha256Digest([]byte("x"))}})
	if !errors.Is(err, boom) {
		t.Fatalf("expected read error, got %v", err)
	}
}

func TestContentAddressedStore(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store")
	st, err := artifact.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("stored artifact")
	exp := artifact.Expected{Digests: []artifact.Digest{sha256Digest(payload)}, Size: int64(len(payload))}
	res, addr, err := st.Put(bytes.NewReader(payload), exp)
	if err != nil {
		t.Fatal(err)
	}
	if res.Size != int64(len(payload)) || addr.Algorithm != "sha256" {
		t.Fatalf("unexpected store result: %+v %+v", res, addr)
	}
	path, err := st.Path(addr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(filepath.ToSlash(path), addr.Hex) || !strings.Contains(filepath.ToSlash(path), "/sha256/") {
		t.Fatalf("unexpected content address path %q", path)
	}
	f, _, err := st.OpenVerified(addr)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("stored bytes differ")
	}

	// Tampering with stored bytes is detected on verified open.
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.OpenVerified(addr); !errors.Is(err, artifact.ErrDigestMismatch) {
		t.Fatalf("expected tamper detection, got %v", err)
	}

	// Mismatched content is never published.
	bad := artifact.Expected{Digests: []artifact.Digest{sha256Digest([]byte("different"))}}
	if _, _, err := st.Put(bytes.NewReader(payload), bad); !errors.Is(err, artifact.ErrDigestMismatch) {
		t.Fatalf("expected mismatch rejection, got %v", err)
	}
	if _, err := st.Path(artifact.Digest{Algorithm: "sha256", Hex: "../escape"}); err == nil {
		t.Fatal("expected invalid address rejection")
	}
}

func TestFetcherRestrictsTransportAndHosts(t *testing.T) {
	payload := []byte("downloaded artifact bytes")
	exp := artifact.Expected{Digests: []artifact.Digest{sha256Digest(payload)}, Size: int64(len(payload))}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good.tgz":
			_, _ = w.Write(payload)
		case "/tampered.tgz":
			// Same length as the valid payload so only the digest can catch it.
			_, _ = w.Write(bytes.Repeat([]byte("y"), len(payload)))
		case "/redirect":
			http.Redirect(w, r, "/good.tgz", http.StatusFound)
		case "/huge.tgz":
			_, _ = w.Write(bytes.Repeat([]byte("x"), 4096))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	host = strings.Split(host, ":")[0]

	st, err := artifact.Open(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}

	// HTTPS is mandatory even for loopback unless explicitly enabled for a test.
	secure := artifact.NewFetcher([]string{host}, false, time.Second)
	if _, _, err := secure.FetchToStore(t.Context(), srv.URL+"/good.tgz", exp, st); !errors.Is(err, artifact.ErrInsecureTransport) {
		t.Fatalf("expected https enforcement, got %v", err)
	}

	// Host allowlist is mandatory and closed.
	unapproved := artifact.NewFetcher([]string{"registry.example"}, true, time.Second)
	if _, _, err := unapproved.FetchToStore(t.Context(), srv.URL+"/good.tgz", exp, st); !errors.Is(err, artifact.ErrHostNotApproved) {
		t.Fatalf("expected host rejection, got %v", err)
	}
	empty := artifact.NewFetcher(nil, true, time.Second)
	if _, _, err := empty.FetchToStore(t.Context(), srv.URL+"/good.tgz", exp, st); !errors.Is(err, artifact.ErrHostNotApproved) {
		t.Fatalf("expected unconfigured host rejection, got %v", err)
	}

	f := artifact.NewFetcher([]string{host}, true, 5*time.Second)
	f.SetMaxBytes(1024)
	if _, addr, err := f.FetchToStore(t.Context(), srv.URL+"/good.tgz", exp, st); err != nil || addr.Hex == "" {
		t.Fatalf("expected verified download, got %v", err)
	}
	if _, _, err := f.FetchToStore(t.Context(), srv.URL+"/tampered.tgz", exp, st); !errors.Is(err, artifact.ErrDigestMismatch) {
		t.Fatalf("expected tampered download rejection, got %v", err)
	}
	if _, _, err := f.FetchToStore(t.Context(), srv.URL+"/huge.tgz", artifact.Expected{
		Digests: []artifact.Digest{sha256Digest(bytes.Repeat([]byte("x"), 4096))},
	}, st); !errors.Is(err, artifact.ErrTooLarge) {
		t.Fatalf("expected size bound enforcement, got %v", err)
	}
	if _, _, err := f.FetchToStore(t.Context(), srv.URL+"/redirect", exp, st); err != nil {
		t.Fatalf("same-host redirect should follow, got %v", err)
	}
	if _, _, err := f.FetchToStore(t.Context(), srv.URL+"/missing.tgz", exp, st); !errors.Is(err, artifact.ErrHTTPStatus) {
		t.Fatalf("expected HTTP status classification, got %v", err)
	}
	if _, _, err := f.FetchToStore(t.Context(), "http://user:pass@"+host+"/good.tgz", exp, st); err == nil {
		t.Fatal("expected embedded-credential URL rejection")
	}
}

func FuzzParseDigest(f *testing.F) {
	f.Add("sha256:" + strings.Repeat("a", 64))
	f.Add("sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64)))
	f.Add("md5:deadbeef")
	f.Fuzz(func(t *testing.T, s string) {
		if d, err := artifact.ParseDigest(s); err == nil {
			if d.Algorithm == "" || d.Hex == "" {
				t.Fatalf("accepted malformed digest %+v from %q", d, s)
			}
		}
		if ds, err := artifact.ParseSRI(s); err == nil {
			for _, d := range ds {
				if d.Rank() == 0 || d.Hex == "" {
					t.Fatalf("accepted unsupported SRI digest %+v", d)
				}
			}
		}
	})
}

func FuzzVerifyReader(f *testing.F) {
	f.Add([]byte("payload"), "sha256:"+fmtHex(sha256Sum([]byte("payload"))))
	f.Add([]byte(""), "sha256:"+strings.Repeat("0", 64))
	f.Fuzz(func(t *testing.T, data []byte, expected string) {
		exp, err := artifact.ParseDigest(expected)
		if err != nil {
			return
		}
		_, _ = artifact.VerifyReader(bytes.NewReader(data), artifact.Expected{
			Digests:  []artifact.Digest{exp},
			MaxBytes: 1 << 20,
		})
	})
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func fmtHex(b []byte) string { return hex.EncodeToString(b) }
