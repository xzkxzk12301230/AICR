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
	ID, Name, Version, Relationship string
	DependsOn                       []string
	Identifier                      struct{ PURL string }
	Licenses                        []string
	Dev, Indirect                   bool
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
	mavenNames := map[string][]string{}
	for _, result := range doc.Results {
		if len(result.Packages) > 0 {
			dir := path.Dir(result.Target)
			filesByDir[dir] = nil
			for _, p := range result.Packages {
				if inventoryEcosystem(result.Target, result.Type, p.Identifier.PURL) == "maven" {
					mavenNames[dir] = append(mavenNames[dir], p.Name)
				}
			}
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
			indexMavenUsage(indexes[dir], mavenNames[dir])
		}
		return indexes[dir]
	}
	type declaredKey struct{ dir, eco, name string }
	type declaration struct{ name, constraint, manifest string }
	declared := map[declaredKey]declaration{}
	var declarationOrder []declaredKey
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
			key := declaredKey{path.Dir(rel), eco, normalizeDependencyName(eco, fact.Package)}
			if previous, exists := declared[key]; !exists {
				declared[key] = declaration{fact.Package, fact.Version, rel}
				declarationOrder = append(declarationOrder, key)
			} else if previous.constraint != fact.Version {
				previous.constraint = ""
				declared[key] = previous
			}
		}
	}
	seen := map[declaredKey]bool{}
	localLicenses := extractLocalManifestLicenses(source)
	var components []models.SBOMComponent
	add := func(p inventoryPackage, target, eco string, unambiguous bool) {
		dir := path.Dir(target)
		name := normalizeDependencyName(eco, p.Name)
		index := indexFor(dir)
		if eco == "pypi" && strings.HasPrefix(path.Base(target), "requirements") && strings.HasSuffix(target, ".txt") && !p.Indirect && p.Relationship != "indirect" {
			p.Dev = p.Dev || pythonRequirementsDev(target)
			index.declare(eco, name, target, p.Dev)
		}
		kind, scope, status, evidence := inventoryUsage(index, eco, name, p, unambiguous)
		key := declaredKey{dir, eco, name}
		constraint := ""
		if kind == "direct" && unambiguous {
			constraint = declared[key].constraint
		}
		completeInventoryVersion(&p, eco, constraint)
		for i, loc := range evidence {
			evidence[i] = path.Join(source.Prefix, loc)
		}
		raw, spdx, risk := policy.ClassifyList(p.Licenses)
		licenseSource := ""
		if !sbom.MissingLicense(raw) {
			licenseSource = "Trivy"
		} else if p.Version != "" {
			if hint, ok := lookupLocalManifestLicense(localLicenses, eco, p.Name, p.Version); ok {
				hRaw, hSPDX, hRisk := policy.ClassifyList(hint.licenses)
				if !sbom.MissingLicense(hSPDX) || !sbom.MissingLicense(hRaw) {
					raw, spdx, risk = hRaw, hSPDX, hRisk
					licenseSource = hint.source
				}
			}
		}
		components = append(components, models.SBOMComponent{
			PURL: p.Identifier.PURL, Name: p.Name, Version: p.Version, VersionConstraint: constraint, SemverKey: sbom.VersionKey(p.Version), Ecosystem: eco,
			DependencyType: kind, Scope: scope, UsageStatus: status, UsageEvidence: evidence,
			ManifestPath: path.Join(source.Prefix, target), LicenseRaw: raw, LicenseSPDX: spdx, LicenseRisk: risk, LicenseSource: licenseSource,
		})
		if kind != "transitive" {
			seen[key] = true
		}
	}
	modulePackages := mavenModulePackageIDs(doc.Results)
	for _, result := range doc.Results {
		copies := mavenAggregateCopies(result, modulePackages)
		firstVersion := map[string]string{}
		multipleVersions := map[string]bool{}
		for i := range result.Packages {
			p := &result.Packages[i]
			if copies[p.ID] || p.Relationship == "workspace" || p.Relationship == "root" {
				continue
			}
			// Compare resolved identities even for reports that put the version
			// only in the PURL.
			completeInventoryVersion(p, inventoryEcosystem(result.Target, result.Type, p.Identifier.PURL), "")
			if first, ok := firstVersion[p.Name]; ok && first != p.Version {
				multipleVersions[p.Name] = true
			}
			firstVersion[p.Name] = p.Version
		}
		for _, p := range result.Packages {
			if p.Name == "" || p.Relationship == "root" || p.Relationship == "workspace" || copies[p.ID] {
				continue
			}
			add(p, result.Target, inventoryEcosystem(result.Target, result.Type, p.Identifier.PURL), !multipleVersions[p.Name])
		}
	}
	// Some analyzers require a lockfile. Keep directly declared constraints
	// visible without claiming that a version range is an installed version.
	for _, key := range declarationOrder {
		if !seen[key] {
			d := declared[key]
			add(inventoryPackage{Name: d.name, Relationship: "direct"}, d.manifest, key.eco, true)
		}
	}
	return deduplicateManifestComponents(components), nil
}

func deduplicateManifestComponents(rows []models.SBOMComponent) []models.SBOMComponent {
	if len(rows) <= 1 {
		return rows
	}
	out := make([]models.SBOMComponent, 0, len(rows))
	indexByKey := make(map[string]int, len(rows))
	for _, row := range rows {
		row.UsageEvidence = deduplicateUsageEvidence(nil, row.UsageEvidence)
		version := strings.TrimSpace(row.Version)
		versionIdentity := ""
		if version == "" {
			versionIdentity = strings.TrimSpace(row.VersionConstraint)
		}
		key := row.ManifestPath + "\x00" +
			strings.ToLower(strings.TrimSpace(row.Ecosystem)) + "\x00" +
			strings.ToLower(strings.TrimSpace(row.Name)) + "\x00" +
			version + "\x00" +
			versionIdentity
		if idx, exists := indexByKey[key]; exists {
			out[idx] = mergeManifestComponent(out[idx], row)
			continue
		}
		indexByKey[key] = len(out)
		out = append(out, row)
	}
	return out
}

func mergeManifestComponent(base, incoming models.SBOMComponent) models.SBOMComponent {
	if sbomUsageStatusRank(incoming.UsageStatus) > sbomUsageStatusRank(base.UsageStatus) {
		base.UsageStatus = incoming.UsageStatus
	}
	if sbomDependencyTypeRank(incoming.DependencyType) > sbomDependencyTypeRank(base.DependencyType) {
		base.DependencyType = incoming.DependencyType
	}
	if sbomScopeRank(incoming.Scope) > sbomScopeRank(base.Scope) {
		base.Scope = incoming.Scope
	}
	base.UsageEvidence = deduplicateUsageEvidence(base.UsageEvidence, incoming.UsageEvidence)
	if strings.TrimSpace(base.PURL) == "" && strings.TrimSpace(incoming.PURL) != "" {
		base.PURL = incoming.PURL
	}
	if strings.TrimSpace(base.VersionConstraint) == "" && strings.TrimSpace(incoming.VersionConstraint) != "" {
		base.VersionConstraint = incoming.VersionConstraint
	}
	if strings.TrimSpace(base.SemverKey) == "" && strings.TrimSpace(incoming.SemverKey) != "" {
		base.SemverKey = incoming.SemverKey
	}
	baseMissingSPDX := strings.TrimSpace(base.LicenseSPDX) == "" || strings.EqualFold(strings.TrimSpace(base.LicenseSPDX), "UNKNOWN")
	incomingKnownSPDX := strings.TrimSpace(incoming.LicenseSPDX) != "" && !strings.EqualFold(strings.TrimSpace(incoming.LicenseSPDX), "UNKNOWN")
	if baseMissingSPDX && (incomingKnownSPDX || (sbom.MissingLicense(base.LicenseRaw) && !sbom.MissingLicense(incoming.LicenseRaw))) {
		base.LicenseRaw = incoming.LicenseRaw
		base.LicenseSPDX = incoming.LicenseSPDX
		base.LicenseRisk = incoming.LicenseRisk
		base.LicenseSource = incoming.LicenseSource
	}
	return base
}

func deduplicateUsageEvidence(base, incoming []string) []string {
	if len(base) == 0 && len(incoming) == 0 {
		if base != nil {
			return base
		}
		if incoming != nil {
			return incoming
		}
		return []string{}
	}
	seen := make(map[string]struct{}, len(base)+len(incoming))
	merged := make([]string, 0, len(base)+len(incoming))
	for _, item := range base {
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		merged = append(merged, item)
	}
	for _, item := range incoming {
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		merged = append(merged, item)
	}
	return merged
}

func sbomUsageStatusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "in_use":
		return 5
	case "declared_unused":
		return 4
	case "transitive":
		return 3
	case "dev_only":
		return 2
	case "unknown":
		return 1
	default:
		return 0
	}
}

func sbomDependencyTypeRank(depType string) int {
	switch strings.ToLower(strings.TrimSpace(depType)) {
	case "direct":
		return 3
	case "transitive":
		return 2
	case "unknown":
		return 1
	default:
		return 0
	}
}

func sbomScopeRank(scope string) int {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "runtime":
		return 3
	case "dev":
		return 2
	case "unknown":
		return 1
	default:
		return 0
	}
}

func applyMavenLicense(row *models.SBOMComponent, catalog sbom.MavenLicenseCatalog, policy sbom.Policy) {
	if row.Ecosystem != "maven" || row.Version == "" || !sbom.MissingLicense(row.LicenseRaw) || !sbom.MissingLicense(row.LicenseSPDX) {
		return
	}
	declaration, ok := catalog[row.Name+":"+row.Version]
	if !ok {
		return
	}
	row.LicenseRaw, row.LicenseSPDX, row.LicenseRisk = declaration.Classify(policy)
	row.LicenseSource = "Maven POM · " + declaration.DeclaredIn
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
	if unambiguous || eco != "maven" && p.Relationship == "direct" {
		if eco == "maven" {
			evidence = append(evidence, x.importEvidence["maven-artifact\x00"+name]...)
		} else {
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

type localLicenseHint struct {
	licenses []string
	source   string
}

func localLicenseMapKey(eco, name, version string) string {
	return strings.ToLower(strings.TrimSpace(eco)) + "\x00" +
		strings.ToLower(strings.TrimSpace(name)) + "\x00" +
		strings.TrimSpace(version)
}

func lookupLocalManifestLicense(index map[string]localLicenseHint, eco, name, version string) (localLicenseHint, bool) {
	if len(index) == 0 {
		return localLicenseHint{}, false
	}
	if h, ok := index[localLicenseMapKey(eco, name, version)]; ok {
		return h, true
	}
	if strings.EqualFold(eco, "composer") && !strings.HasPrefix(version, "v") {
		if h, ok := index[localLicenseMapKey(eco, name, "v"+version)]; ok {
			return h, true
		}
	}
	return localLicenseHint{}, false
}

func extractLocalManifestLicenses(source scanSource) map[string]localLicenseHint {
	hints := make(map[string]localLicenseHint)
	for _, file := range source.Files {
		base := strings.ToLower(filepath.Base(file))
		switch base {
		case "package-lock.json":
			raw, ok := readSmallFile(file, 32<<20)
			if !ok {
				continue
			}
			var lockDoc struct {
				Packages map[string]struct {
					Name     string `json:"name"`
					Version  string `json:"version"`
					License  any    `json:"license"`
					Licenses any    `json:"licenses"`
				} `json:"packages"`
			}
			if json.Unmarshal(raw, &lockDoc) != nil {
				continue
			}
			for pkgPath, entry := range lockDoc.Packages {
				ver := strings.TrimSpace(entry.Version)
				if ver == "" {
					continue
				}
				pkgName := strings.TrimSpace(entry.Name)
				if pkgName == "" {
					normalized := strings.ReplaceAll(pkgPath, "\\", "/")
					if idx := strings.LastIndex(normalized, "node_modules/"); idx >= 0 {
						pkgName = strings.TrimSpace(normalized[idx+len("node_modules/"):])
					}
				}
				if pkgName == "" {
					continue
				}
				lics := sbom.ParseFlexibleJSONLicenseField(entry.License)
				if len(lics) == 0 {
					lics = sbom.ParseFlexibleJSONLicenseField(entry.Licenses)
				}
				if len(lics) > 0 {
					hints[localLicenseMapKey("npm", pkgName, ver)] = localLicenseHint{licenses: lics, source: "Lockfile"}
				}
			}

		case "composer.lock":
			raw, ok := readSmallFile(file, 16<<20)
			if !ok {
				continue
			}
			var compDoc struct {
				Packages []struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					License any    `json:"license"`
				} `json:"packages"`
				PackagesDev []struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					License any    `json:"license"`
				} `json:"packages-dev"`
			}
			if json.Unmarshal(raw, &compDoc) != nil {
				continue
			}
			for _, list := range [][]struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				License any    `json:"license"`
			}{compDoc.Packages, compDoc.PackagesDev} {
				for _, entry := range list {
					name := strings.TrimSpace(entry.Name)
					ver := strings.TrimSpace(entry.Version)
					lics := sbom.ParseFlexibleJSONLicenseField(entry.License)
					if name == "" || ver == "" || len(lics) == 0 {
						continue
					}
					hints[localLicenseMapKey("composer", name, ver)] = localLicenseHint{licenses: lics, source: "Lockfile"}
					if trimmed := strings.TrimPrefix(ver, "v"); trimmed != ver {
						hints[localLicenseMapKey("composer", name, trimmed)] = localLicenseHint{licenses: lics, source: "Lockfile"}
					}
				}
			}

		case "package.json":
			raw, ok := readSmallFile(file, 4<<20)
			if !ok {
				continue
			}
			var pkgDoc struct {
				Name     string `json:"name"`
				Version  string `json:"version"`
				License  any    `json:"license"`
				Licenses any    `json:"licenses"`
			}
			if json.Unmarshal(raw, &pkgDoc) != nil || pkgDoc.Name == "" || pkgDoc.Version == "" {
				continue
			}
			lics := sbom.ParseFlexibleJSONLicenseField(pkgDoc.License)
			if len(lics) == 0 {
				lics = sbom.ParseFlexibleJSONLicenseField(pkgDoc.Licenses)
			}
			if len(lics) > 0 {
				hints[localLicenseMapKey("npm", pkgDoc.Name, pkgDoc.Version)] = localLicenseHint{licenses: lics, source: "Manifest"}
			}
		}
	}
	return hints
}
