package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sbom"
)

// Trivy omits some Maven scopes, even with --include-dev-deps. Ask its same
// offline POM resolver for missing direct versions and their reported licenses.
// The original declaration determines scope and usage.
func fillMavenDeclaredVersions(ctx context.Context, source scanSource, rows []models.SBOMComponent, workspace string, reportFor func(string) (string, error), policy sbom.Policy) error {
	pending := map[string]map[string]bool{}
	for _, row := range rows {
		if row.Ecosystem != "maven" || row.Version != "" || row.DependencyType != "direct" || path.Base(row.ManifestPath) != "pom.xml" {
			continue
		}
		if pending[row.ManifestPath] == nil {
			pending[row.ManifestPath] = map[string]bool{}
		}
		pending[row.ManifestPath][row.Name] = true
	}
	if len(pending) == 0 {
		return nil
	}
	staging, err := os.MkdirTemp(workspace, "aicr-sbom-poms-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	// The private staging parent stays mode 0700. Only its readable child
	// is bind-mounted for the unprivileged sandbox UID.
	root := filepath.Join(staging, "source")
	changed := false
	for _, file := range source.Files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if filepath.Base(file) != "pom.xml" {
			continue
		}
		rel, err := filepath.Rel(source.Root, file)
		if err != nil || !filepath.IsLocal(rel) || isGeneratedOrBundledSourcePath(filepath.ToSlash(rel)) {
			continue
		}
		raw, ok := readSmallFile(file, 4<<20)
		if !ok {
			continue
		}
		target := path.Join(source.Prefix, filepath.ToSlash(rel))
		if deps := pending[target]; len(deps) > 0 {
			updated := mavenVersionProbe(raw, deps)
			if updated != nil {
				raw, changed = updated, true
			}
		}
		dest := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, raw, 0644); err != nil {
			return err
		}
	}
	if !changed {
		return nil
	}
	report, err := reportFor(root)
	if err != nil {
		return err
	}
	var doc struct {
		SchemaVersion int
		Results       []inventoryResult
	}
	if err := json.Unmarshal([]byte(report), &doc); err != nil {
		return err
	}
	if doc.SchemaVersion != 2 {
		return fmt.Errorf("unsupported Trivy report version %d", doc.SchemaVersion)
	}
	type componentKey struct{ manifest, name string }
	resolved := map[componentKey]inventoryPackage{}
	modules := mavenModulePackageIDs(doc.Results)
	for _, r := range doc.Results {
		target := path.Join(source.Prefix, r.Target)
		if len(pending[target]) == 0 {
			continue
		}
		copies := mavenAggregateCopies(r, modules)
		for _, pkg := range r.Packages {
			if !pending[target][pkg.Name] || pkg.Relationship != "direct" || copies[pkg.ID] {
				continue
			}
			completeInventoryVersion(&pkg, "maven", "")
			if pkg.Version == "" {
				continue
			}
			key := componentKey{target, pkg.Name}
			if prev, ok := resolved[key]; ok {
				if prev.Version != pkg.Version {
					resolved[key] = inventoryPackage{}
				} else if !slices.Equal(prev.Licenses, pkg.Licenses) {
					prev.Licenses = nil
					resolved[key] = prev
				}
				continue
			}
			resolved[key] = pkg
		}
	}
	for i := range rows {
		row := &rows[i]
		pkg := resolved[componentKey{row.ManifestPath, row.Name}]
		if row.Version != "" || row.Ecosystem != "maven" || row.DependencyType != "direct" || pkg.Version == "" {
			continue
		}
		pkg.Identifier.PURL = row.PURL
		completeInventoryVersion(&pkg, "maven", "")
		row.Version, row.SemverKey, row.PURL = pkg.Version, sbom.VersionKey(pkg.Version), pkg.Identifier.PURL
		if sbom.MissingLicense(row.LicenseRaw) && len(pkg.Licenses) > 0 {
			row.LicenseRaw, row.LicenseSPDX, row.LicenseRisk = policy.ClassifyList(pkg.Licenses)
			if !sbom.MissingLicense(row.LicenseRaw) {
				row.LicenseSource = "Trivy"
			}
		}
	}
	return nil
}

// Preserve the original parent, BOM imports, properties, module layout, and
// all unrelated XML verbatim. Only explicit requested dependency declarations
// in the temporary POM are given a scope that Trivy resolves.
func mavenVersionProbe(raw []byte, wanted map[string]bool) []byte {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var stack []string
	var out bytes.Buffer
	var copied int64
	for {
		start := dec.InputOffset()
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		switch t := token.(type) {
		case xml.StartElement:
			if t.Name.Local == "dependency" && slices.Equal(stack, []string{"project", "dependencies"}) {
				var d pomDependency
				if err := dec.DecodeElement(&d, &t); err != nil {
					return nil
				}
				if !wanted[strings.TrimSpace(d.Group)+":"+strings.TrimSpace(d.Artifact)] {
					continue
				}
				d.Scope = "compile"
				out.Write(raw[copied:start])
				enc := xml.NewEncoder(&out)
				if err := enc.EncodeElement(d, t); err != nil {
					return nil
				}
				copied = dec.InputOffset()
				continue
			}
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		}
	}
	if copied == 0 {
		return nil
	}
	out.Write(raw[copied:])
	return out.Bytes()
}
