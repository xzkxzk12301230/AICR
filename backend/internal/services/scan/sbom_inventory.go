package scan

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/sbom"
)

type inventoryPackage struct {
	Name, Version, Relationship string
	Identifier                  struct{ PURL string }
	Licenses                    []string
	Dev, Indirect               bool
}
type inventoryResult struct {
	Target, Type string
	Packages     []inventoryPackage
}

func inventoryEcosystem(target, kind, purl string) string {
	if typ, _, ok := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/"); ok && strings.HasPrefix(purl, "pkg:") {
		if typ == "golang" {
			return "go"
		}
		return typ
	}
	if eco := dependencyEcosystem(models.Finding{FilePath: target}); eco != "" {
		return eco
	}
	return strings.ToLower(kind)
}

func inventoryComponents(source scanSource, report string, policy sbom.Policy) ([]models.SBOMComponent, error) {
	var doc struct {
		SchemaVersion int
		Results       []inventoryResult
	}
	if err := json.Unmarshal([]byte(report), &doc); err != nil {
		return nil, err
	}
	if doc.SchemaVersion != 2 {
		return nil, fmt.Errorf("unsupported Trivy report version %d", doc.SchemaVersion)
	}

	// Separate package roots so imports in a sibling service cannot establish
	// use of another service's copy of a dependency.
	filesByDir := map[string][]string{".": nil}
	for _, result := range doc.Results {
		if len(result.Packages) > 0 {
			filesByDir[path.Dir(result.Target)] = nil
		}
	}
	for _, file := range source.Files {
		base := filepath.Base(file)
		if base == "package.json" || base == "composer.json" || base == "go.mod" || base == "pom.xml" {
			filesByDir[path.Dir(relativeDisplayPath(source.Root, file))] = nil
		}
	}
	for _, file := range source.Files {
		rel := relativeDisplayPath(source.Root, file)
		if isGeneratedOrBundledSourcePath(rel) {
			continue
		}
		dir := path.Dir(rel)
		for dir != "." {
			if _, ok := filesByDir[dir]; ok {
				break
			}
			dir = path.Dir(dir)
		}
		filesByDir[dir] = append(filesByDir[dir], file)
	}
	indexes := map[string]*dependencyReachabilityIndex{}
	indexFor := func(dir string) *dependencyReachabilityIndex {
		if indexes[dir] == nil {
			indexes[dir] = indexDependencyFiles(source.Root, filesByDir[dir], true)
		}
		return indexes[dir]
	}
	type declaredKey struct{ dir, eco, name string }
	seen := map[declaredKey]bool{}
	var components []models.SBOMComponent
	add := func(p inventoryPackage, target, eco, constraint string, unambiguous bool) {
		dir := path.Dir(target)
		name := normalizeDependencyName(eco, p.Name)
		index := indexFor(dir)
		if eco == "pypi" && strings.HasPrefix(path.Base(target), "requirements") && strings.HasSuffix(target, ".txt") && !p.Indirect && p.Relationship != "indirect" {
			p.Dev = p.Dev || pythonRequirementsDev(target)
			index.declare(eco, name, target, p.Dev)
		}
		kind, scope, status, evidence := inventoryUsage(index, eco, name, p, unambiguous)
		for i, loc := range evidence {
			evidence[i] = path.Join(source.Prefix, loc)
		}
		raw, spdx, risk := policy.ClassifyList(p.Licenses)
		components = append(components, models.SBOMComponent{
			PURL: p.Identifier.PURL, Name: p.Name, Version: p.Version, VersionConstraint: constraint, SemverKey: sbom.VersionKey(p.Version), Ecosystem: eco,
			DependencyType: kind, Scope: scope, UsageStatus: status, UsageEvidence: evidence,
			ManifestPath: path.Join(source.Prefix, target), LicenseRaw: raw, LicenseSPDX: spdx, LicenseRisk: risk,
		})
		if kind != "transitive" {
			seen[declaredKey{dir, eco, name}] = true
		}
	}
	for _, result := range doc.Results {
		firstVersion := map[string]string{}
		multipleVersions := map[string]bool{}
		for _, p := range result.Packages {
			if first, ok := firstVersion[p.Name]; ok && first != p.Version {
				multipleVersions[p.Name] = true
			}
			firstVersion[p.Name] = p.Version
		}
		for _, p := range result.Packages {
			if p.Name == "" || p.Relationship == "root" || p.Relationship == "workspace" {
				continue
			}
			add(p, result.Target, inventoryEcosystem(result.Target, result.Type, p.Identifier.PURL), "", !multipleVersions[p.Name])
		}
	}
	// Some analyzers require a lockfile. Keep directly declared constraints
	// visible without claiming that a version range is an installed version.
	for _, file := range source.Files {
		base := filepath.Base(file)
		if base != "package.json" && base != "composer.json" && base != "pom.xml" {
			continue
		}
		rel := relativeDisplayPath(source.Root, file)
		if isGeneratedOrBundledSourcePath(rel) {
			continue
		}
		raw, ok := readSmallFile(file, 4<<20)
		if !ok {
			continue
		}
		eco := dependencyEcosystem(models.Finding{FilePath: rel})
		for _, fact := range dependencyFactsForPackages(rel, string(raw), nil) {
			name := normalizeDependencyName(eco, fact.Package)
			if !seen[declaredKey{path.Dir(rel), eco, name}] {
				add(inventoryPackage{Name: fact.Package, Relationship: "direct"}, rel, eco, fact.Version, true)
			}
		}
	}
	return components, nil
}

func inventoryUsage(x *dependencyReachabilityIndex, eco, name string, p inventoryPackage, unambiguous bool) (kind, scope, status string, evidence []string) {
	kind, scope, status = "unknown", "unknown", "unknown"
	evidence = []string{}
	decl := x.declarations[eco][name]
	switch {
	case p.Indirect || p.Relationship == "indirect":
		kind, status = "transitive", "transitive"
	case p.Relationship == "direct" || decl != nil && unambiguous:
		kind = "direct"
	}
	if p.Dev || (decl != nil && decl.Dev && !decl.Prod && kind == "direct") || x.lockDev[eco][name] {
		scope = "dev"
	} else if kind != "unknown" {
		scope = "runtime"
	}
	if unambiguous || p.Relationship == "direct" {
		// Maven group prefixes frequently cover multiple artifacts. A group
		// import alone cannot identify the artifact that supplied the class.
		if eco != "maven" {
			if loc, ok := x.importLocation(eco, name); ok {
				for _, token := range dependencyReferenceTokens(eco, name) {
					evidence = append(evidence, x.importEvidence[eco+"\x00"+token]...)
					if len(evidence) > 0 {
						break
					}
				}
				if len(evidence) == 0 {
					evidence = append(evidence, loc)
				}
			}
		}
		for _, token := range dependencyReferenceTokens(eco, name) {
			if len(evidence) == 0 {
				evidence = append(evidence, x.configEvidence[strings.ToLower(token)]...)
			}
		}
		if len(evidence) > 0 {
			return kind, "runtime", "in_use", evidence
		}
	}
	if scope == "dev" {
		return kind, scope, "dev_only", evidence
	}
	if kind != "direct" || x.incomplete || decl == nil || !decl.Prod || runtimeLoadedPackages[eco][name] {
		return
	}
	for _, token := range dependencyReferenceTokens(eco, name) {
		if _, ok := x.references[strings.ToLower(token)]; ok {
			return
		}
	}
	if eco == "npm" || eco == "pypi" || eco == "go" {
		status = "declared_unused"
	}
	return
}
