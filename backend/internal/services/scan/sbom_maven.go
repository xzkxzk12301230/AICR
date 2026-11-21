package scan

import (
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Maven coordinates do not necessarily resemble Java import names. These
// prefixes identify API namespaces, with longer entries for split artifacts.
// A shared groupId alone is never sufficient, particularly for starters.
var mavenAPINamespaces = map[string]string{
	"com.google.gson":                            "com.google.code.gson:gson",
	"com.google.common":                          "com.google.guava:guava",
	"com.google.common.util.concurrent.internal": "com.google.guava:failureaccess",
	"com.google.crypto.tink":                     "com.google.crypto.tink:tink",
	"com.google.crypto.tink.integration.awskms":  "com.google.crypto.tink:tink-awskms",
	"com.google.crypto.tink.integration.gcpkms":  "com.google.crypto.tink:tink-gcpkms",
	"com.fasterxml.jackson.databind":             "com.fasterxml.jackson.core:jackson-databind",
	"com.fasterxml.jackson.annotation":           "com.fasterxml.jackson.core:jackson-annotations",
	"com.fasterxml.jackson.core":                 "com.fasterxml.jackson.core:jackson-core",
	"org.apache.http.client":                     "org.apache.httpcomponents:httpclient",
	"org.apache.http.impl.client":                "org.apache.httpcomponents:httpclient",
	"org.apache.commons.lang3":                   "org.apache.commons:commons-lang3",
	"org.apache.commons.io":                      "commons-io:commons-io",
	"org.owasp.encoder":                          "org.owasp.encoder:encoder",
	"org.owasp.encoder.tag":                      "org.owasp.encoder:encoder-jsp",
	"org.owasp.esapi":                            "org.owasp.esapi:esapi",
	"org.h2":                                     "com.h2database:h2",
	"lombok":                                     "org.projectlombok:lombok",
	"org.junit.jupiter.api":                      "org.junit.jupiter:junit-jupiter-api",
	"org.junit.jupiter.params":                   "org.junit.jupiter:junit-jupiter-params",
	"org.springframework.jdbc":                   "org.springframework:spring-jdbc",
	"org.springframework.web.bind":               "org.springframework:spring-web",
	"org.springframework.web.servlet":            "org.springframework:spring-webmvc",
	"org.springframework.boot.autoconfigure":     "org.springframework.boot:spring-boot-autoconfigure",
	"org.springframework.boot.SpringApplication": "org.springframework.boot:spring-boot",
}

var mavenDriverConfig = regexp.MustCompile(`(?i)^\s*(?:spring\.datasource\.driver[-.]class[-.]name|driver-class-name|driverClassName)\s*[:=]\s*["']?([a-zA-Z_$][\w$]*(?:\.[\w$]+)+)["']?\s*(?:#.*)?$`)

var h2DatasourceURL = regexp.MustCompile(`(?i)^\s*spring\.datasource\.url\s*[:=]\s*["']?jdbc:h2:`)

func (x *dependencyReachabilityIndex) recordMavenConfig(line, loc string) {
	if m := mavenDriverConfig.FindStringSubmatch(line); m != nil {
		x.recordImport("maven", m[1], loc)
	} else if h2DatasourceURL.MatchString(line) {
		recordDependencyEvidence(x.importEvidence, "maven-artifact\x00com.h2database:h2", loc)
	}
}

func indexMavenUsage(index *dependencyReachabilityIndex, packages []string) {
	imports := index.imports["maven"]
	if len(imports) == 0 {
		return
	}
	conventional := map[string]string{}
	servletAPI, otherServletAPI := false, false
	add := func(name string) {
		switch name {
		case "javax.servlet:javax.servlet-api":
			servletAPI = true
		case "javax.servlet:servlet-api", "jakarta.servlet:jakarta.servlet-api":
			otherServletAPI = true
		}
		group, artifact, ok := strings.Cut(name, ":")
		if ok && strings.Contains(group, ".") && !strings.ContainsAny(artifact, ".-:") && artifact != "" {
			conventional[group+"."+artifact] = name
		}
	}
	for _, name := range packages {
		add(name)
	}
	for name := range index.declarations["maven"] {
		add(name)
	}
	if servletAPI && !otherServletAPI {
		conventional["javax.servlet"] = "javax.servlet:javax.servlet-api"
	}
	var names []string
	for name := range imports {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for prefix := strings.TrimSuffix(name, "."); prefix != ""; {
			owner := mavenAPINamespaces[prefix]
			if owner == "" {
				owner = conventional[prefix]
			}
			if owner != "" {
				for _, location := range index.importEvidence["maven\x00"+name] {
					recordDependencyEvidence(index.importEvidence, "maven-artifact\x00"+owner, location)
				}
				break
			}
			i := strings.LastIndexByte(prefix, '.')
			if i < 0 {
				break
			}
			prefix = prefix[:i]
		}
	}
}

// Trivy repeats Maven workspace packages in the reactor report and in each
// module's report. Its package IDs include the resolving module's identity.
func mavenModulePackageIDs(results []inventoryResult) map[string][]string {
	modules := map[string][]string{}
	for _, r := range results {
		if path.Base(r.Target) != "pom.xml" {
			continue
		}
		var root string
		var ids []string
		for _, pkg := range r.Packages {
			switch pkg.Relationship {
			case "root":
				root = pkg.ID
			case "workspace":
			default:
				if pkg.ID != "" {
					ids = append(ids, pkg.ID)
				}
			}
		}
		if root != "" {
			modules[root] = ids
		}
	}
	return modules
}

func mavenAggregateCopies(r inventoryResult, modules map[string][]string) map[string]bool {
	if path.Base(r.Target) != "pom.xml" {
		return nil
	}
	copies := map[string]bool{}
	var pending []string
	edges := map[string][]string{}
	for _, pkg := range r.Packages {
		switch pkg.Relationship {
		case "workspace":
			for _, id := range modules[pkg.ID] {
				copies[id] = true
			}
		case "root":
			pending = append(pending, pkg.DependsOn...)
		default:
			edges[pkg.ID] = pkg.DependsOn
		}
	}
	// Preserve the reactor's own direct and transitive dependencies, even
	// if the same artifact is also reported in a child's graph.
	visited := map[string]bool{}
	for len(copies) > 0 && len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if !visited[id] {
			visited[id] = true
			delete(copies, id)
			pending = append(pending, edges[id]...)
		}
	}
	return copies
}

var mavenLiteralVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]*$`)

func fixedMavenVersion(value string) string {
	v := strings.TrimSpace(value)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		v = v[1 : len(v)-1]
	}
	if !mavenLiteralVersion.MatchString(v) || strings.EqualFold(v, "unknown") || v == "LATEST" || v == "RELEASE" {
		return ""
	}
	return v
}

func completeInventoryVersion(p *inventoryPackage, eco, constraint string) {
	// PURLs may carry the resolved version even when the separate field is
	// empty. Keep qualifiers and subpaths intact when adding a known version.
	purl := p.Identifier.PURL
	base, suffix := purl, ""
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		base, suffix = purl[:i], purl[i:]
	}
	if eco == "maven" {
		p.Version = fixedMavenVersion(p.Version)
	}
	if strings.HasPrefix(base, "pkg:") {
		if _, encoded, ok := strings.Cut(path.Base(base), "@"); ok && encoded != "" {
			if p.Version == "" {
				if v, err := url.PathUnescape(encoded); err == nil {
					p.Version = v
				}
			}
			if eco != "maven" {
				return
			}
			p.Version = fixedMavenVersion(p.Version)
			base = strings.TrimSuffix(base, "@"+encoded)
		}
	}
	if eco != "maven" {
		return
	}
	if p.Version == "" {
		p.Version = fixedMavenVersion(constraint)
	}
	if base == "" {
		group, artifact, ok := strings.Cut(p.Name, ":")
		if !ok || group == "" || artifact == "" {
			return
		}
		base = "pkg:maven/" + url.PathEscape(group) + "/" + url.PathEscape(artifact)
	}
	if p.Version != "" && strings.HasPrefix(base, "pkg:maven/") {
		base += "@" + url.PathEscape(p.Version)
	}
	p.Identifier.PURL = base + suffix
}
