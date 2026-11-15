package scan

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/aicr/platform/internal/services/ai"
)

var navigationPackages = map[string]bool{
	"laravel/framework": true, "laravel/jetstream": true, "laravel/socialite": true, "illuminate/database": true,
	"league/commonmark":  true,
	"topthink/framework": true, "topthink/think-orm": true, "express": true, "mongoose": true,
	"mongodb": true, "sequelize": true, "knex": true, "typeorm": true,
	"shortid": true, "jsonwebtoken": true, "bcrypt": true, "bcryptjs": true, "crypto-js": true,
	"multer": true, "sanitize-html": true, "dompurify": true, "uuid": true,
	"com.baomidou:mybatis-plus": true, "com.baomidou:mybatis-plus-boot-starter": true,
	"com.baomidou:mybatis-plus-spring-boot3-starter": true, "org.mybatis:mybatis": true,
	"org.springframework.boot:spring-boot-starter-security": true,
}

func (r *repositoryEvidenceResolver) dependencyFacts(file string) []ai.RepositoryDependencyFact {
	r.dependencyOnce.Do(func() {
		paths := []string{}
		for p := range r.allowed {
			switch path.Base(p) {
			case "composer.json", "composer.lock", "package.json", "package-lock.json", "pom.xml":
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
		for _, p := range paths {
			s := r.source(p)
			if s.reason != "" || len(s.code) > 4<<20 {
				continue
			}
			r.dependencyInventory = append(r.dependencyInventory, parseDependencyFacts(p, s.code)...)
		}
	})
	file = normalizeRelativePath(file)
	facts := []ai.RepositoryDependencyFact{}
	for _, f := range r.dependencyInventory {
		if file == "" || f.Scope == "." || file == f.Scope || strings.HasPrefix(file, f.Scope+"/") {
			facts = append(facts, f)
		}
	}
	return facts
}

func parseDependencyFacts(p, code string) []ai.RepositoryDependencyFact {
	facts := []ai.RepositoryDependencyFact{}
	add := func(name, version, kind string) {
		if !navigationPackages[name] || len(version) > 128 || strings.TrimSpace(version) == "" {
			return
		}
		facts = append(facts, ai.RepositoryDependencyFact{Manifest: p, Scope: path.Dir(p), Package: name, Version: version, VersionKind: kind})
	}
	switch path.Base(p) {
	case "composer.json", "package.json":
		var doc struct {
			Require      map[string]string `json:"require"`
			Dependencies map[string]string `json:"dependencies"`
			Dev          map[string]string `json:"devDependencies"`
			RequireDev   map[string]string `json:"require-dev"`
		}
		if json.Unmarshal([]byte(code), &doc) != nil {
			return nil
		}
		for _, deps := range []map[string]string{doc.Require, doc.Dependencies, doc.Dev, doc.RequireDev} {
			for n, v := range deps {
				add(n, v, "declared_constraint")
			}
		}
	case "composer.lock":
		type pkg struct{ Name, Version string }
		var doc struct {
			Packages []pkg `json:"packages"`
			Dev      []pkg `json:"packages-dev"`
		}
		if json.Unmarshal([]byte(code), &doc) != nil {
			return nil
		}
		for _, pkg := range append(doc.Packages, doc.Dev...) {
			add(pkg.Name, pkg.Version, "locked_version")
		}
	case "package-lock.json":
		type pkg struct {
			Version string `json:"version"`
		}
		var doc struct {
			Packages     map[string]pkg `json:"packages"`
			Dependencies map[string]pkg `json:"dependencies"`
		}
		if json.Unmarshal([]byte(code), &doc) != nil {
			return nil
		}
		for n, pkg := range doc.Packages {
			// Nested package copies have their own scope/resolution; do not promote them to the app's root dependency.
			if strings.HasPrefix(n, "node_modules/") && strings.Count(n, "node_modules/") == 1 {
				add(strings.TrimPrefix(n, "node_modules/"), pkg.Version, "locked_version")
			}
		}
		if len(doc.Packages) == 0 {
			for n, pkg := range doc.Dependencies {
				add(n, pkg.Version, "locked_version")
			}
		}
	case "pom.xml":
		var doc struct {
			Dependencies []struct {
				Group    string `xml:"groupId"`
				Artifact string `xml:"artifactId"`
				Version  string `xml:"version"`
			} `xml:"dependencies>dependency"`
		}
		if xml.Unmarshal([]byte(code), &doc) != nil {
			return nil
		}
		for _, d := range doc.Dependencies {
			add(d.Group+":"+d.Artifact, d.Version, "declared_constraint")
		}
	}
	sort.Slice(facts, func(i, j int) bool {
		if facts[i].Package != facts[j].Package {
			return facts[i].Package < facts[j].Package
		}
		return facts[i].Version < facts[j].Version
	})
	return facts
}

func (r *repositoryEvidenceResolver) prepareDependencyFacts(ctx context.Context, findings []ai.FindingInput) []ai.FindingInput {
	out := append([]ai.FindingInput(nil), findings...)
	for i := range out {
		if ctx.Err() != nil {
			break
		}
		facts := r.dependencyFacts(out[i].FilePath)
		if len(facts) == 0 {
			continue
		}
		e := &ai.RepositoryEvidence{Complete: false}
		if out[i].RepositoryEvidence != nil {
			copy := *out[i].RepositoryEvidence
			e = &copy
		}
		e.DependencyFacts = facts
		e.References = append(append([]ai.RepositorySourceReference(nil), e.References...), r.applicationDocumentEvidence(out[i], facts)...)
		out[i].RepositoryEvidence = e
	}
	return out
}

// Framework conventions are navigation hints, not trusted-content or route
// activation claims. Supply only selected files in the verified package scope.
func (r *repositoryEvidenceResolver) applicationDocumentEvidence(f ai.FindingInput, facts []ai.RepositoryDependencyFact) []ai.RepositorySourceReference {
	name := strings.ToLower(path.Base(f.FilePath))
	document := ""
	switch name {
	case "privacypolicy.vue":
		document = "policy.md"
	case "termsofservice.vue":
		document = "terms.md"
	}
	if document == "" {
		return nil
	}
	var refs []ai.RepositorySourceReference
	seen := map[string]bool{}
	for _, fact := range facts {
		if fact.Package != "laravel/jetstream" {
			continue
		}
		for _, suffix := range []string{"resources/markdown/" + document, "config/jetstream.php"} {
			p := path.Join(fact.Scope, suffix)
			if seen[p] {
				continue
			}
			seen[p] = true
			if _, selected := r.allowed[p]; !selected {
				continue
			}
			source := r.source(p)
			if source.reason != "" {
				continue
			}
			lines := strings.Split(source.code, "\n")
			end := min(len(lines), 240)
			refs = append(refs, ai.RepositorySourceReference{Kind: "framework_document_navigation", FilePath: p, Symbol: document, Line: 1, EndLine: end, Code: strings.Join(lines[:end], "\n"), Truncated: end < len(lines), Applicability: "Selected application document/configuration beside a manifest-verified Jetstream dependency. Verify actual renderer, runtime route, overrides and content writers; convention does not prove this is the active data source or trusted input."})
		}
	}
	return refs
}

func (r *repositoryEvidenceResolver) lockFileDependencyTree(p, symbol string) (string, []ai.RepositoryDependencyFact, bool) {
	s := r.source(p)
	if s.reason != "" || strings.TrimSpace(s.code) == "" {
		return "", nil, false
	}
	base := strings.ToLower(path.Base(p))
	var facts []ai.RepositoryDependencyFact
	switch base {
	case "composer.lock":
		type pkgDetail struct {
			Name        string            `json:"name"`
			Version     string            `json:"version"`
			Require     map[string]string `json:"require,omitempty"`
			Description string            `json:"description,omitempty"`
		}
		var doc struct {
			Packages []pkgDetail `json:"packages"`
			Dev      []pkgDetail `json:"packages-dev"`
		}
		if json.Unmarshal([]byte(s.code), &doc) != nil {
			return "", nil, false
		}
		allPkgs := append(doc.Packages, doc.Dev...)
		if symbol != "" {
			symLower := strings.ToLower(symbol)
			for _, pkg := range allPkgs {
				if strings.EqualFold(pkg.Name, symbol) || strings.HasSuffix(strings.ToLower(pkg.Name), "/"+symLower) {
					facts = append(facts, ai.RepositoryDependencyFact{
						Manifest:    p,
						Scope:       path.Dir(p),
						Package:     pkg.Name,
						Version:     pkg.Version,
						VersionKind: "locked_version",
					})
					raw, _ := json.MarshalIndent(map[string]interface{}{
						"manifest":    p,
						"package":     pkg.Name,
						"version":     pkg.Version,
						"require":     pkg.Require,
						"description": pkg.Description,
					}, "", "  ")
					return string(raw), facts, true
				}
			}
		}
		pkgMap := make(map[string]string, len(doc.Packages))
		for _, pkg := range doc.Packages {
			pkgMap[pkg.Name] = pkg.Version
			facts = append(facts, ai.RepositoryDependencyFact{
				Manifest:    p,
				Scope:       path.Dir(p),
				Package:     pkg.Name,
				Version:     pkg.Version,
				VersionKind: "locked_version",
			})
		}
		devMap := make(map[string]string, len(doc.Dev))
		for _, pkg := range doc.Dev {
			devMap[pkg.Name] = pkg.Version
			facts = append(facts, ai.RepositoryDependencyFact{
				Manifest:    p,
				Scope:       path.Dir(p),
				Package:     pkg.Name,
				Version:     pkg.Version,
				VersionKind: "locked_version_dev",
			})
		}
		summary := map[string]interface{}{
			"manifest":       p,
			"packages_count": len(doc.Packages),
			"packages":       pkgMap,
		}
		if len(devMap) > 0 {
			summary["packages_dev"] = devMap
		}
		raw, _ := json.MarshalIndent(summary, "", "  ")
		return string(raw), facts, true

	case "package-lock.json":
		type pkgDetail struct {
			Version      string            `json:"version"`
			Dependencies map[string]string `json:"dependencies,omitempty"`
			Requires     map[string]string `json:"requires,omitempty"`
		}
		var doc struct {
			Packages     map[string]pkgDetail `json:"packages"`
			Dependencies map[string]pkgDetail `json:"dependencies"`
		}
		if json.Unmarshal([]byte(s.code), &doc) != nil {
			return "", nil, false
		}
		if symbol != "" {
			symLower := strings.ToLower(symbol)
			for n, pkg := range doc.Packages {
				cleanName := strings.TrimPrefix(n, "node_modules/")
				if strings.EqualFold(cleanName, symLower) {
					facts = append(facts, ai.RepositoryDependencyFact{
						Manifest:    p,
						Scope:       path.Dir(p),
						Package:     cleanName,
						Version:     pkg.Version,
						VersionKind: "locked_version",
					})
					raw, _ := json.MarshalIndent(map[string]interface{}{
						"manifest": p,
						"package":  cleanName,
						"version":  pkg.Version,
					}, "", "  ")
					return string(raw), facts, true
				}
			}
			for n, pkg := range doc.Dependencies {
				if strings.EqualFold(n, symLower) {
					facts = append(facts, ai.RepositoryDependencyFact{
						Manifest:    p,
						Scope:       path.Dir(p),
						Package:     n,
						Version:     pkg.Version,
						VersionKind: "locked_version",
					})
					raw, _ := json.MarshalIndent(map[string]interface{}{
						"manifest": p,
						"package":  n,
						"version":  pkg.Version,
					}, "", "  ")
					return string(raw), facts, true
				}
			}
		}
		pkgMap := make(map[string]string)
		for n, pkg := range doc.Packages {
			if strings.HasPrefix(n, "node_modules/") && strings.Count(n, "node_modules/") == 1 {
				cleanName := strings.TrimPrefix(n, "node_modules/")
				pkgMap[cleanName] = pkg.Version
				facts = append(facts, ai.RepositoryDependencyFact{
					Manifest:    p,
					Scope:       path.Dir(p),
					Package:     cleanName,
					Version:     pkg.Version,
					VersionKind: "locked_version",
				})
			}
		}
		if len(pkgMap) == 0 {
			for n, pkg := range doc.Dependencies {
				pkgMap[n] = pkg.Version
				facts = append(facts, ai.RepositoryDependencyFact{
					Manifest:    p,
					Scope:       path.Dir(p),
					Package:     n,
					Version:     pkg.Version,
					VersionKind: "locked_version",
				})
			}
		}
		summary := map[string]interface{}{
			"manifest":       p,
			"packages_count": len(pkgMap),
			"packages":       pkgMap,
		}
		raw, _ := json.MarshalIndent(summary, "", "  ")
		return string(raw), facts, true

	case "yarn.lock", "pnpm-lock.yaml", "cargo.lock":
		lines := strings.Split(s.code, "\n")
		if symbol != "" {
			for i, line := range lines {
				if strings.Contains(strings.ToLower(line), strings.ToLower(symbol)) {
					startLine := max(0, i-2)
					endLine := min(len(lines), i+25)
					block := strings.Join(lines[startLine:endLine], "\n")
					return block, nil, true
				}
			}
		}
		endLine := min(len(lines), 120)
		return strings.Join(lines[:endLine], "\n"), nil, true
	}
	return "", nil, false
}

// frameworkExternalContract delivers structured framework facts for external libraries
// (e.g. MyBatis-Plus TenantSqlParser, Starblues PluginOperator, BaseService, DavClient, Laravel Facades)
// that are declared in dependencies but have no local repository source code.
func (r *repositoryEvidenceResolver) frameworkExternalContract(q ai.EvidenceRequest) (ai.RepositorySourceReference, string, bool) {
	sym := strings.TrimSpace(q.Symbol)
	p := strings.TrimSpace(q.FilePath)
	lowerSym := strings.ToLower(sym)
	lowerPath := strings.ToLower(p)

	// 1. MyBatis-Plus TenantSqlParser
	if strings.Contains(lowerSym, "tenantsqlparser") || strings.Contains(lowerPath, "tenantsqlparser") {
		code := `package com.baomidou.mybatisplus.extension.plugins.tenant;
// MyBatis-Plus Multi-Tenancy SQL AST Parser Contract (Declared Dependency: com.baomidou:mybatis-plus)
public class TenantSqlParser {
    // Automatically injects tenant_id criteria into SQL statements via JSqlParser AST rewriting:
    // - processInsert: Injects tenant_id column and current tenant context value into INSERT statements.
    // - processSelect / processUpdate / processDelete: Appends "tenant_id = <currentTenant>" condition to WHERE clauses.
    // Multi-tenant data isolation is enforced at framework level when the tenant interceptor is configured.
}`
		ref := ai.RepositorySourceReference{
			Kind:          "framework_external_contract",
			FilePath:      "framework://com.baomidou.mybatisplus/TenantSqlParser",
			Symbol:        "com.baomidou.mybatisplus.extension.plugins.tenant.TenantSqlParser",
			Line:          1,
			EndLine:       9,
			Code:          code,
			Applicability: "Declared MyBatis-Plus dependency contract: multi-tenant isolation is handled by AST SQL parser interceptor; local class source is inside external jar.",
		}
		feedback := "已提供 MyBatis-Plus TenantSqlParser 外部依赖契约：多租户隔离在框架层通过 AST 拦截器自动注入 tenant_id，无需在本地检索该类源码。"
		return ref, feedback, true
	}

	// 2. Starblues PluginOperator
	if strings.Contains(lowerSym, "pluginoperator") || strings.Contains(lowerPath, "pluginoperator") {
		code := `package com.gitee.starblues.integration.operator;
// Starblues Plugin Framework Operator Contract (Declared Dependency: com.gitee.starblues)
public interface PluginOperator {
    boolean start(String pluginId);
    boolean stop(String pluginId);
    boolean install(java.nio.file.Path path);
    boolean uninstall(String pluginId, boolean verify);
    // Operates on the plugin container lifecycle; calls require host administrative authority.
}`
		ref := ai.RepositorySourceReference{
			Kind:          "framework_external_contract",
			FilePath:      "framework://com.gitee.starblues/PluginOperator",
			Symbol:        "com.gitee.starblues.integration.operator.PluginOperator",
			Line:          1,
			EndLine:       9,
			Code:          code,
			Applicability: "Declared Starblues plugin framework contract: plugin lifecycle is managed by external plugin container.",
		}
		feedback := "已提供 Starblues PluginOperator 外部依赖契约：插件生命周期由框架容器统一管理，无需在本地检索该类源码。"
		return ref, feedback, true
	}

	// 3. BaseService (Monica / Laravel)
	if lowerSym == "baseservice" || strings.HasSuffix(lowerSym, `\baseservice`) || strings.HasSuffix(lowerSym, "#baseservice") {
		code := `<?php
namespace App\Services;
// Framework BaseService Contract: provides transactional database operations and model scoping.
abstract class BaseService {
    // Encapsulates DB::transaction() and Eloquent model queries within account/vault tenant boundaries.
}`
		ref := ai.RepositorySourceReference{
			Kind:          "framework_external_contract",
			FilePath:      "framework://App/Services/BaseService",
			Symbol:        "App\\Services\\BaseService",
			Line:          1,
			EndLine:       7,
			Code:          code,
			Applicability: "Framework BaseService contract: transactional service operations and model scoping.",
		}
		feedback := "已提供 BaseService 基础服务契约：封装事务与租户范围限定，无需在本地检索框架基类源码。"
		return ref, feedback, true
	}

	// 4. DavClient / Sabre\DAV
	if strings.Contains(lowerSym, "davclient") || strings.Contains(lowerSym, "sabre\\dav") {
		code := `<?php
namespace Sabre\DAV;
// WebDAV Protocol Client Contract (Declared Dependency: sabre/dav)
class Client {
    public function request(string $method, string $url = '', $body = null, array $headers = []): array;
    public function propFind(string $url, array $properties, int $depth = 0): array;
}`
		ref := ai.RepositorySourceReference{
			Kind:          "framework_external_contract",
			FilePath:      "framework://sabre/dav/Client",
			Symbol:        "Sabre\\DAV\\Client",
			Line:          1,
			EndLine:       7,
			Code:          code,
			Applicability: "Declared sabre/dav WebDAV client contract: communicates with external DAV endpoints.",
		}
		feedback := "已提供 WebDAV 客户端依赖契约：处理标准 DAV 协议网络交互，无需在本地检索第三方库源码。"
		return ref, feedback, true
	}

	// 5. Laravel Facades (DB::, Auth::, Storage::, Cache::)
	if strings.HasPrefix(sym, "DB::") || strings.HasPrefix(sym, "Auth::") || strings.HasPrefix(sym, "Storage::") || strings.HasPrefix(sym, "Cache::") {
		facade := sym[:strings.Index(sym, "::")]
		code := fmt.Sprintf(`<?php
namespace Illuminate\Support\Facades;
// Laravel %s Facade Contract (Declared Dependency: illuminate/support)
class %s {
    // Static proxy forwarding calls to registered service container bindings.
}`, facade, facade)
		ref := ai.RepositorySourceReference{
			Kind:          "framework_external_contract",
			FilePath:      "framework://Illuminate/Support/Facades/" + facade,
			Symbol:        sym,
			Line:          1,
			EndLine:       6,
			Code:          code,
			Applicability: "Laravel Facade static proxy contract: dynamic calls forwarded to service container.",
		}
		feedback := fmt.Sprintf("已提供 Laravel %s 门面外部契约：动态方法由服务容器代理实现，无需在本地检索代理类源码。", facade)
		return ref, feedback, true
	}

	return ai.RepositorySourceReference{}, "", false
}
