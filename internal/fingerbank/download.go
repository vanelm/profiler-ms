package fingerbank

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	defaultBaseURL = "https://api.fingerbank.org/api/v2"
	downloadPath   = "/download/db"
	dbFilename     = "fingerbank.sqlite3"
)

// Download fetches the Fingerbank upstream SQLite database and saves it to destDir.
// Returns the path to the downloaded file.
// If prog is non-nil, download progress is reported to it.
func Download(apiKey, destDir string, tlsSkipVerify bool, prog *Progress) (string, error) {
	if apiKey == "" {
		return "", fmt.Errorf("fingerbank API key is required for download")
	}

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", fmt.Errorf("create dest dir: %w", err)
	}

	url := fmt.Sprintf("%s%s?key=%s", defaultBaseURL, downloadPath, apiKey)

	logFingerbank().Info("downloading upstream DB", "url", defaultBaseURL+downloadPath)

	client := &http.Client{
		Timeout:   5 * time.Minute,
		Transport: ProxyTransport(tlsSkipVerify),
	}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("download request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("download failed: HTTP %d: %s", resp.StatusCode, string(body))
	}

	destPath := filepath.Join(destDir, dbFilename)
	tmpPath := destPath + ".tmp"

	f, err := os.Create(tmpPath)
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}

	var src io.Reader = resp.Body
	if prog != nil {
		prog.begin("downloading", resp.ContentLength)
		src = &progressReader{r: resp.Body, prog: prog}
	}

	n, err := io.Copy(f, src)
	if closeErr := f.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(tmpPath)
		return "", fmt.Errorf("write db file: %w", err)
	}

	// Atomic rename
	if err := os.Rename(tmpPath, destPath); err != nil {
		os.Remove(tmpPath)
		return "", fmt.Errorf("rename temp file: %w", err)
	}

	logFingerbank().Info("download complete", "path", destPath, "size_bytes", n)
	return destPath, nil
}

// progressReader wraps an io.Reader and reports bytes read to a Progress.
type progressReader struct {
	r    io.Reader
	prog *Progress
	n    int64
}

func (pr *progressReader) Read(p []byte) (int, error) {
	n, err := pr.r.Read(p)
	pr.n += int64(n)
	pr.prog.set(pr.n)
	return n, err
}
