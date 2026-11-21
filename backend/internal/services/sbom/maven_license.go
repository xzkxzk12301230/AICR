package sbom

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Projected from versioned release POMs from Maven Central with
// deploy/build_maven_license_catalog.py. No repository URLs from scanned
// projects are contacted during collection.
//
//go:embed maven-licenses.json
var bundledMavenLicenses []byte

type MavenLicenseDeclaration struct {
	Licenses   []string `json:"licenses"`
	Comments   []string `json:"comments,omitempty"`
	DeclaredIn string   `json:"declared_in"`
	SHA256     string   `json:"sha256"`
}

type MavenLicenseCatalog map[string]MavenLicenseDeclaration

// Maven's model treats separate licenses as alternatives unless qualified by
// the publisher. Comments can assign different licenses to code and content.
// Preserve such terms for review rather than inventing an SPDX operator.
func (d MavenLicenseDeclaration) Classify(policy Policy) (raw, expression, risk string) {
	if len(d.Licenses) == 1 && len(d.Comments) == 0 {
		return policy.ClassifyList(d.Licenses)
	}
	names := slices.Clone(d.Licenses)
	if len(d.Comments) > 0 {
		for i, comment := range d.Comments {
			if comment != "" {
				names[i] += " (" + comment + ")"
			}
		}
		return strings.Join(names, " | "), "UNKNOWN", "unknown"
	}
	terms := make([]string, 0, len(names))
	for _, name := range names {
		id, _ := policy.Classify(name)
		if id == "UNKNOWN" {
			id = "LicenseRef-Unknown"
		}
		terms = append(terms, "("+id+")")
	}
	expression, risk = policy.Classify(strings.Join(terms, " OR "))
	return strings.Join(names, " | "), expression, risk
}

var releaseCoordinate = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.+-]*$`)

func parseMavenLicenseCatalog(data []byte) (MavenLicenseCatalog, error) {
	var catalog MavenLicenseCatalog
	if err := json.Unmarshal(data, &catalog); err != nil {
		return nil, err
	}
	if len(catalog) == 0 {
		return nil, fmt.Errorf("empty Maven license catalog")
	}
	for coord, entry := range catalog {
		digest, err := hex.DecodeString(entry.SHA256)
		if err != nil || len(digest) != 32 || !releaseCoordinate.MatchString(coord) || !releaseCoordinate.MatchString(entry.DeclaredIn) ||
			strings.HasSuffix(strings.ToUpper(coord), "-SNAPSHOT") || strings.HasSuffix(strings.ToUpper(entry.DeclaredIn), "-SNAPSHOT") || len(entry.Licenses) == 0 ||
			(len(entry.Comments) != 0 && len(entry.Comments) != len(entry.Licenses)) {
			return nil, fmt.Errorf("invalid Maven license declaration for %q", coord)
		}
	}
	return catalog, nil
}

var defaultMavenLicenses = func() MavenLicenseCatalog {
	catalog, err := parseMavenLicenseCatalog(bundledMavenLicenses)
	if err != nil {
		panic(err)
	}
	return catalog
}()

var mirrorCatalog struct {
	sync.Mutex
	path string
	info os.FileInfo
	data MavenLicenseCatalog
}

// A configured mirror's declarations take precedence over public metadata.
// The bundled map stays read-only across concurrent scans.
func LoadMavenLicenseCatalog(file string) (MavenLicenseCatalog, error) {
	if file == "" {
		return defaultMavenLicenses, nil
	}
	mirrorCatalog.Lock()
	defer mirrorCatalog.Unlock()
	f, err := os.Open(file)
	if err != nil {
		return defaultMavenLicenses, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return defaultMavenLicenses, err
	}
	prev := mirrorCatalog.info
	if file == mirrorCatalog.path && prev != nil && os.SameFile(prev, info) && prev.Size() == info.Size() && prev.ModTime() == info.ModTime() {
		return mirrorCatalog.data, nil
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return defaultMavenLicenses, err
	}
	catalog, err := parseMavenLicenseCatalog(data)
	if err != nil {
		return defaultMavenLicenses, err
	}
	for coord, entry := range defaultMavenLicenses {
		if _, ok := catalog[coord]; !ok {
			catalog[coord] = entry
		}
	}
	mirrorCatalog.path, mirrorCatalog.info, mirrorCatalog.data = file, info, catalog
	return catalog, nil
}
