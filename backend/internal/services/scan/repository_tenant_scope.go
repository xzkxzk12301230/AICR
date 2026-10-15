package scan

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// On 2026-10-14, 11 of 18 unfinished idurar business chains kept
// tenant_isolation unknown: the models had no tenant fields and queries
// filtered only by _id, but the model could not rule out "a global mongoose
// tenant plugin or model-level tenant field" it had not been shown. Whether
// any tenant scoping exists anywhere in the scanned source is a question the
// host can answer by searching it.
var tenantScopeIdentifier = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_$])(tenant(?:_?ids?|s)?|tenancy|multi[_-]?tenan(?:t|cy)\w*|organi[sz]ation_?ids?|org_?ids?|company_?ids?|workspace_?ids?)(?:$|[^a-z0-9_$])`)

const tenantScopeMaxSites = 8

// tenantScopeFact states whether the scanned source contains tenant,
// organization, company or workspace scoping identifiers.
func (r *repositoryEvidenceResolver) tenantScopeFact(ctx context.Context) string {
	if cached, ok := r.cache.Load("@tenant_scope_fact"); ok {
		return cached.(string)
	}
	paths := make([]string, 0, len(r.allowed))
	for path := range r.allowed {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var sites []string
	total, searched := 0, 0
	for _, path := range paths {
		if ctx.Err() != nil {
			return ""
		}
		source := r.source(path)
		if source.reason != "" {
			continue
		}
		searched++
		for i, line := range strings.Split(source.code, "\n") {
			if m := tenantScopeIdentifier.FindStringSubmatch(line); m != nil {
				total++
				if len(sites) < tenantScopeMaxSites {
					sites = append(sites, fmt.Sprintf("%s:%d（%s）", path, i+1, m[1]))
				}
			}
		}
	}
	var fact string
	if total == 0 {
		fact = fmt.Sprintf("主机检索：在全部 %d 个扫描源码文件中未发现租户/组织/公司/工作区作用域标识（如 tenantId、organizationId、companyId、workspaceId）、租户中间件或 ORM 租户插件，源码中不存在租户模型。按客户分实例部署属于部署方式，不是源码缺陷。", searched)
	} else {
		fact = fmt.Sprintf("主机检索：扫描源码中存在租户/组织作用域标识（共 %d 处），tenant_isolation 需按其实际执行情况审计：%s。", total, strings.Join(sites, "、"))
	}
	r.cache.Store("@tenant_scope_fact", fact)
	return fact
}
