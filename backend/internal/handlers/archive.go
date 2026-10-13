// Package handlers - archive extraction helpers.
package handlers

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Archive extraction is an untrusted input boundary. Keep both per-entry and
// aggregate limits so a small compressed upload cannot exhaust disk or memory.
const (
	maxProjectArchiveUploadBytes int64 = 10 << 30
	maxArchiveFiles              int64 = 100000
	maxArchiveBytes              int64 = 1 << 30 // 1 GiB total extracted data
	maxArchiveEntryBytes         int64 = 10 << 30
	maxArchiveRatio                    = 100
)

type extractBudget struct {
	files int64
	bytes int64
}

func (b *extractBudget) reserve(size int64) error {
	if size < 0 || size > maxArchiveEntryBytes {
		return fmt.Errorf("archive entry exceeds %d bytes", maxArchiveEntryBytes)
	}
	if b.files >= maxArchiveFiles {
		return fmt.Errorf("archive contains more than %d files", maxArchiveFiles)
	}
	if b.bytes > maxArchiveBytes-size {
		return fmt.Errorf("archive expands beyond %d bytes", maxArchiveBytes)
	}
	b.files++
	b.bytes += size
	return nil
}

// extractZip 解压 zip 文件到目标目录
func extractZip(zipPath, destDir string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()

	budget := &extractBudget{}
	for _, f := range r.File {
		if err := extractZipFile(f, destDir, budget); err != nil {
			return err
		}
	}
	return nil
}

func extractZipFile(f *zip.File, destDir string, budget *extractBudget) error {
	path, ok := safeExtractPath(destDir, f.Name)
	if !ok {
		return fmt.Errorf("unsafe archive path: %q", f.Name)
	}

	if f.FileInfo().IsDir() {
		if budget.files >= maxArchiveFiles {
			return fmt.Errorf("archive contains more than %d entries", maxArchiveFiles)
		}
		budget.files++
		return os.MkdirAll(path, 0755)
	}
	if f.FileInfo().Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("symlink entries are not allowed: %q", f.Name)
	}
	if f.UncompressedSize64 > uint64(maxArchiveEntryBytes) {
		return fmt.Errorf("archive entry exceeds %d bytes: %q", maxArchiveEntryBytes, f.Name)
	}
	if f.CompressedSize64 > 0 && f.UncompressedSize64 > uint64(f.CompressedSize64)*maxArchiveRatio+1<<20 {
		return fmt.Errorf("archive compression ratio is too high: %q", f.Name)
	}
	if err := budget.reserve(int64(f.UncompressedSize64)); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}

	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	if _, err = io.CopyN(out, rc, int64(f.UncompressedSize64)); err != nil && err != io.EOF {
		_ = out.Close()
		_ = os.Remove(path)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// extractTarGz 解压 tar.gz 文件到目标目录
func extractTarGz(tarPath, destDir string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	budget := &extractBudget{}
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		path, ok := safeExtractPath(destDir, header.Name)
		if !ok {
			return fmt.Errorf("unsafe archive path: %q", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if budget.files >= maxArchiveFiles {
				return fmt.Errorf("archive contains more than %d entries", maxArchiveFiles)
			}
			budget.files++
			if err := os.MkdirAll(path, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := budget.reserve(header.Size); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				return err
			}
			out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, os.FileMode(header.Mode)&0755)
			if err != nil {
				return err
			}
			if _, err := io.CopyN(out, tr, header.Size); err != nil && err != io.EOF {
				_ = out.Close()
				_ = os.Remove(path)
				return err
			}
			if err := out.Close(); err != nil {
				_ = os.Remove(path)
				return err
			}
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return fmt.Errorf("unsupported archive entry type: %q", header.Name)
		}
	}
	return nil
}

func safeExtractPath(destDir, name string) (string, bool) {
	cleanName := filepath.Clean(name)
	if cleanName == "." || filepath.IsAbs(cleanName) {
		return "", false
	}

	target := filepath.Join(destDir, cleanName)
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", false
	}

	rel, err := filepath.Rel(absDest, absTarget)
	if err != nil {
		return "", false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return target, true
}
