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
// tenant plugin or model-level tenant field" it had not been shown. Report the
// identifiers the host actually searched, together with the read coverage.
var tenantScopeIdentifier = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_$])(tenant(?:_?(?:ids?|plugins?|scopes?|handlers?|middlewares?|filters?|sqlparser|line(?:inner)?interceptor|linehandler)|s)?|tenancy|multi[_-]?tenan(?:t|cy)\w*|organi[sz]ation_?ids?|org_?ids?|company_?ids?|workspace_?ids?)(?:$|[^a-z0-9_$])`)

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
	if searched == 0 {
		return ""
	}
	var fact string
	if total == 0 {
		if searched == len(paths) {
			fact = fmt.Sprintf("主机检索：本次选定 %d 个文件，已读取 %d 个（全部选定文件均已读取）。全部 %d 个已读取文件中未发现租户/组织/公司/工作区作用域标识（如 tenantId、organizationId、companyId、workspaceId）或 ORM 租户插件（0 处命中）。若当前链路查询与模型仅按主键或单用户 ID 过滤，请结合已提供的查询/模型源码评估 tenant_isolation（单租户源码范围可标为 not_applicable，勿因猜测不存在的全局租户插件而重复检索或停留在 unknown；标识缺失本身不证明安全）。", len(paths), searched, searched)
		} else {
			fact = fmt.Sprintf("主机检索：本次选定 %d 个文件，已读取 %d 个（另有 %d 个文件未读取）。已读取文件中未发现租户/组织/公司/工作区作用域标识（如 tenantId、organizationId、companyId、workspaceId）或 ORM 租户插件；由于存在未读文件，不可据此排除租户作用域。", len(paths), searched, len(paths)-searched)
		}
	} else {
		fact = fmt.Sprintf("主机检索：扫描源码中存在租户/组织作用域标识（共 %d 处），tenant_isolation 需按其实际执行情况审计：%s。", total, strings.Join(sites, "、"))
	}
	r.cache.Store("@tenant_scope_fact", fact)
	return fact
}
