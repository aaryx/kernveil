package installer

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/installplan"
)

// StagePipWheelhouse copies every verified .whl artifact from store into
// <stageDir>/wheelhouse after re-verifying its content-addressed digest,
// returning the wheelhouse path suitable for `--no-index --find-links`.
func StagePipWheelhouse(store *artifact.Store, plan installplan.Plan, stageDir string) (string, error) {
	if store == nil {
		return "", errors.New("artifact store is required")
	}
	if strings.TrimSpace(stageDir) == "" {
		return "", errors.New("staging directory is required")
	}
	wheelhouse := filepath.Join(stageDir, "wheelhouse")
	if err := os.MkdirAll(wheelhouse, 0o700); err != nil {
		return "", fmt.Errorf("create wheelhouse dir: %w", err)
	}
	for _, a := range plan.Artifacts {
		base := filepath.Base(a.Filename)
		if base == "" || base == "." || base == ".." || base != a.Filename || strings.ContainsAny(base, `/\`) {
			return "", fmt.Errorf("unsafe artifact filename %q", a.Filename)
		}
		if !strings.HasSuffix(strings.ToLower(base), ".whl") {
			return "", fmt.Errorf("offline binary-only pip staging requires .whl artifacts (got %q)", base)
		}
		d, err := artifact.ParseDigest(a.VerifiedDigest)
		if err != nil {
			return "", fmt.Errorf("parse artifact digest for %q: %w", base, err)
		}
		f, _, err := store.OpenVerified(d)
		if err != nil {
			return "", fmt.Errorf("open verified artifact %q: %w", base, err)
		}
		dstPath := filepath.Join(wheelhouse, base)
		err = writeStream0600(dstPath, f)
		_ = f.Close()
		if err != nil {
			return "", fmt.Errorf("stage wheel %q: %w", base, err)
		}
	}
	return wheelhouse, nil
}

// StageNPMOfflineCache materializes a verified npm v5 _cacache tree under
// <stageDir>/npm-cache containing every artifact in plan.Artifacts (re-verified
// on read from store), indexed by its resolved URL for `npm ci --offline --cache`.
func StageNPMOfflineCache(store *artifact.Store, plan installplan.Plan, stageDir string) (string, error) {
	if store == nil {
		return "", errors.New("artifact store is required")
	}
	if strings.TrimSpace(stageDir) == "" {
		return "", errors.New("staging directory is required")
	}
	cacheRoot := filepath.Join(stageDir, "npm-cache")
	cacache := filepath.Join(cacheRoot, "_cacache")
	if err := os.MkdirAll(cacache, 0o700); err != nil {
		return "", fmt.Errorf("create npm cache dir: %w", err)
	}

	nowMS := time.Now().UTC().UnixMilli()
	for _, a := range plan.Artifacts {
		base := filepath.Base(a.Filename)
		if base == "" || base == "." || base == ".." || base != a.Filename || strings.ContainsAny(base, `/\`) {
			return "", fmt.Errorf("unsafe artifact filename %q", a.Filename)
		}
		d, err := artifact.ParseDigest(a.VerifiedDigest)
		if err != nil {
			return "", fmt.Errorf("parse artifact digest for %q: %w", base, err)
		}
		f, _, err := store.OpenVerified(d)
		if err != nil {
			return "", fmt.Errorf("open verified artifact %q: %w", base, err)
		}
		data, rerr := io.ReadAll(io.LimitReader(f, 64<<20))
		_ = f.Close()
		if rerr != nil {
			return "", fmt.Errorf("read verified artifact %q: %w", base, rerr)
		}

		sum512 := sha512.Sum512(data)
		hex512 := hex.EncodeToString(sum512[:])
		sri := "sha512-" + base64.StdEncoding.EncodeToString(sum512[:])

		contentPath := filepath.Join(cacache, "content-v2", "sha512", hex512[0:2], hex512[2:4], hex512[4:])
		if err := os.MkdirAll(filepath.Dir(contentPath), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(contentPath, data, 0o600); err != nil {
			return "", err
		}

		if strings.TrimSpace(a.URL) != "" {
			keys := []string{
				"pacote:tarball:" + a.URL,
				"make-fetch-happen:request-cache:" + a.URL,
			}
			for _, key := range keys {
				if err := writeCacacheIndexEntry(cacache, key, sri, len(data), nowMS); err != nil {
					return "", err
				}
			}
		}
	}
	return cacheRoot, nil
}

func writeCacacheIndexEntry(cacacheDir, key, sri string, size int, tsMS int64) error {
	kh := sha256.Sum256([]byte(key))
	khex := hex.EncodeToString(kh[:])
	idxPath := filepath.Join(cacacheDir, "index-v5", khex[0:2], khex[2:4], khex[4:])
	if err := os.MkdirAll(filepath.Dir(idxPath), 0o700); err != nil {
		return err
	}
	rec := struct {
		Key       string `json:"key"`
		Integrity string `json:"integrity"`
		Time      int64  `json:"time"`
		Size      int    `json:"size"`
	}{
		Key:       key,
		Integrity: sri,
		Time:      tsMS,
		Size:      size,
	}
	jsonBytes, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	entrySum := sha1.Sum(jsonBytes)
	line := hex.EncodeToString(entrySum[:]) + "\t" + string(jsonBytes) + "\n"
	f, err := os.OpenFile(idxPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(line)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func writeStream0600(dst string, src io.Reader) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, src); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
