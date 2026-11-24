package handlers

// access_scope.go is the single place that decides which projects, scans and
// findings a role may see and what it may do with them. Every list query
// scopes through projectScopeQuery / scopeByProjectColumn and every
// single-object check goes through canUserAccessProject, so a role change is
// made here once instead of in each handler.
//
// Role model:
//   - super_admin      everything.
//   - dept_admin       projects of its department plus projects it owns or
//                      is a member of; management rights unchanged.
//   - member           only projects it owns or is a project member of.
//   - security_officer read every project, scan, finding and report; may run
//                      the finding audit (review/confirm/reject, close false
//                      positives, status, severity, review comments) on
//                      any project;
//                      may not create/modify projects, start scans, manage
//                      people or change system configuration.
//   - auditor          operation/audit logs (read only), finding counts and
//                      the project name list (id, name, department name,
//                      created time only, via projectNameItem); no project
//                      detail, scan, finding or report content and no
//                      writes. An auditor bound to a department (every
//                      auditor a dept_admin creates) sees only that
//                      department: logs of its users, counts and names of
//                      its projects. An auditor without a department (only
//                      super_admin can create one) sees everything.
// Unknown or empty roles fall back to the member scope for reads and are
// never granted the global or audit capabilities.

import (
	"strings"

	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/models"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// Route-level role lists.
var (
	// projectWriterRoles may create/modify projects, start scans and use the
	// other generic write endpoints (the historical canWrite group).
	projectWriterRoles = []string{models.RoleSuperAdmin, models.RoleDeptAdmin, models.RoleMember}
	// findingAuditRoles may call the finding-audit endpoints; the handler
	// still checks the project through canAuditFindingProject.
	findingAuditRoles = []string{models.RoleSuperAdmin, models.RoleDeptAdmin, models.RoleMember, models.RoleSecurityOfficer}
	// auditLogReaderRoles may read the operation/audit log.
	auditLogReaderRoles = []string{models.RoleSuperAdmin, models.RoleAuditor}
)

// roleSeesAllProjects reports whether role reads every project unscoped.
func roleSeesAllProjects(role string) bool {
	return role == models.RoleSuperAdmin || role == models.RoleSecurityOfficer
}

// roleCanReadProjectData reports whether role may read project, scan,
// finding or report content at all (subject to the project scope).
func roleCanReadProjectData(role string) bool {
	return role != models.RoleAuditor
}

// roleListsProjectNamesOnly reports whether GET /projects returns only the
// minimal project name list (projectNameItem) for role, globally, instead of
// scoped Project models. Every other project read stays closed to that role.
func roleListsProjectNamesOnly(role string) bool {
	return role == models.RoleAuditor
}

// roleCanViewFindingDetail reports whether role may open finding details,
// code snippets, finding lists and report bodies (subject to project scope).
func roleCanViewFindingDetail(role string) bool {
	return roleCanReadProjectData(role)
}

// roleCanModifyProjects reports whether role may create/modify/delete
// projects, start scans or change project configuration.
func roleCanModifyProjects(role string) bool {
	for _, allowed := range projectWriterRoles {
		if role == allowed {
			return true
		}
	}
	return false
}

// roleCanAuditFindings reports whether role may perform finding audit
// actions (subject to canAuditFindingProject for the concrete project).
func roleCanAuditFindings(role string) bool {
	for _, allowed := range findingAuditRoles {
		if role == allowed {
			return true
		}
	}
	return false
}

// roleCanReadAuditLogs reports whether role may read the operation log.
func roleCanReadAuditLogs(role string) bool {
	for _, allowed := range auditLogReaderRoles {
		if role == allowed {
			return true
		}
	}
	return false
}

// roleFindingStatsGlobal reports whether finding statistics are global for
// role; other roles get statistics over their visible projects. A
// department-bound auditor is narrowed further by statsScope.
func roleFindingStatsGlobal(role string) bool {
	return role == models.RoleSuperAdmin || role == models.RoleSecurityOfficer || role == models.RoleAuditor
}

// roleGrantableBy reports whether actorRole may change an existing user's
// role to targetRole. Only super_admin grants dept_admin, security_officer
// and auditor through a role change; dept_admin may only set member, and
// roleChangeableBy further limits which current roles it may change.
// auditor is never granted to an existing account by dept_admin because it
// reads the global operation log.
func roleGrantableBy(actorRole, targetRole string) bool {
	if !models.IsValidRole(targetRole) {
		return false
	}
	switch actorRole {
	case models.RoleSuperAdmin:
		return true
	case models.RoleDeptAdmin:
		return targetRole == models.RoleMember
	}
	return false
}

// roleCreatableBy reports whether actorRole may create a new account with
// targetRole. dept_admin may create member and auditor accounts; the new
// account is always placed in the dept_admin's own department by the caller
// (CreateMember). Everything else follows roleGrantableBy.
func roleCreatableBy(actorRole, targetRole string) bool {
	if actorRole == models.RoleDeptAdmin && targetRole == models.RoleAuditor {
		return true
	}
	return roleGrantableBy(actorRole, targetRole)
}

// roleChangeableBy reports whether actorRole may change an account whose
// current role is currentRole to targetRole. super_admin may change any role.
// dept_admin may only set member on a member account (UpdateMemberRole
// answers 409 role_unchanged for that, since nothing changes): it may not
// promote a member to auditor or any other role, and it may not change an
// auditor (not even back to member).
func roleChangeableBy(actorRole, currentRole, targetRole string) bool {
	if !roleGrantableBy(actorRole, targetRole) {
		return false
	}
	switch actorRole {
	case models.RoleSuperAdmin:
		return true
	case models.RoleDeptAdmin:
		return currentRole == models.RoleMember
	}
	return false
}

// roleManageableBy reports whether actorRole may manage (view, edit, reset
// password, enable/disable) an existing account whose current role is
// targetRole. Role changes are further limited by roleChangeableBy and
// deletion by roleDeletableBy. The department check for dept_admin is done
// by the caller (canManageMember). dept_admin manages member and auditor
// accounts of its own department; security_officer, dept_admin and
// super_admin accounts are managed by super_admin only.
func roleManageableBy(actorRole, targetRole string) bool {
	switch actorRole {
	case models.RoleSuperAdmin:
		return true
	case models.RoleDeptAdmin:
		return targetRole == models.RoleMember || targetRole == models.RoleAuditor
	}
	return false
}

// roleDeletableBy reports whether actorRole may delete an account whose
// current role is targetRole (on top of roleManageableBy and the department
// check). dept_admin may delete member accounts only; an auditor it can only
// disable and enable.
func roleDeletableBy(actorRole, targetRole string) bool {
	switch actorRole {
	case models.RoleSuperAdmin:
		return true
	case models.RoleDeptAdmin:
		return targetRole == models.RoleMember
	}
	return false
}

// projectScopeCondition is the pure form of projectScopeQuery: the WHERE
// condition over the projects table aliased as "sp". unrestricted means no
// condition applies; a role that may not read project data gets "1 = 0".
func projectScopeCondition(role, userID, deptID string) (condition string, args []interface{}, unrestricted bool) {
	if roleSeesAllProjects(role) {
		return "", nil, true
	}
	if !roleCanReadProjectData(role) || strings.TrimSpace(userID) == "" {
		return "1 = 0", nil, false
	}
	const ownOrMember = "sp.owner_id = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = sp.id AND pm.user_id = ? AND pm.deleted_at IS NULL)"
	if role == models.RoleDeptAdmin && strings.TrimSpace(deptID) != "" {
		return "(sp.department_id = ? OR " + ownOrMember + ")", []interface{}{strings.TrimSpace(deptID), userID, userID}, false
	}
	return "(" + ownOrMember + ")", []interface{}{userID, userID}, false
}

// projectScopeSubquery builds "SELECT sp.id FROM projects sp WHERE <scope>"
// on db. It ignores soft deletion; callers that must hide deleted projects
// filter that themselves (or pass excludeDeleted).
func projectScopeSubquery(db *gorm.DB, role, userID, deptID string, excludeDeleted bool) (*gorm.DB, bool) {
	condition, args, unrestricted := projectScopeCondition(role, userID, deptID)
	if unrestricted {
		return nil, true
	}
	sub := db.Session(&gorm.Session{NewDB: true}).Table("projects AS sp").Select("sp.id").Where(condition, args...)
	if excludeDeleted {
		sub = sub.Where("sp.deleted_at IS NULL")
	}
	return sub, false
}

// projectScopeQuery returns the subquery of project ids visible to the user
// (nil and true when the role is unrestricted).
func (h *Handler) projectScopeQuery(role, userID string) (*gorm.DB, bool) {
	deptID := ""
	if role == models.RoleDeptAdmin {
		deptID = h.userDepartmentID(userID)
	}
	return projectScopeSubquery(h.DB, role, userID, deptID, false)
}

// scopeByProjectColumnWith restricts query so column (a project id column
// such as "findings.project_id" or "projects.id") is in the visible set.
func scopeByProjectColumnWith(query, db *gorm.DB, role, userID, deptID, column string) *gorm.DB {
	sub, unrestricted := projectScopeSubquery(db, role, userID, deptID, false)
	if unrestricted {
		return query
	}
	return query.Where(column+" IN (?)", sub)
}

// scopeByProjectColumn is scopeByProjectColumnWith for the request user.
func (h *Handler) scopeByProjectColumn(query *gorm.DB, role, userID, column string) *gorm.DB {
	deptID := ""
	if role == models.RoleDeptAdmin {
		deptID = h.userDepartmentID(userID)
	}
	return scopeByProjectColumnWith(query, h.DB, role, userID, deptID, column)
}

// canAccessProject decides read access to a project and everything below it
// (scans, findings, details, reports, SSE, exports) for the request user.
func (h *Handler) canAccessProject(c *gin.Context, project *models.Project) bool {
	if project == nil {
		return false
	}
	userID := middleware.GetUserID(c)
	role := middleware.GetUserRole(c)
	user := models.User{Role: role}
	user.ID = userID
	if role == models.RoleDeptAdmin && h.DB != nil {
		var stored models.User
		if err := h.DB.Select("department_id").First(&stored, "id = ?", userID).Error; err == nil {
			user.DepartmentID = stored.DepartmentID
		}
	}
	return h.canUserAccessProject(&user, project)
}

// canUserAccessProject is canAccessProject for an explicit user (also used by
// API-token principals). user.Role and, for dept_admin, user.DepartmentID
// must be set.
func (h *Handler) canUserAccessProject(user *models.User, project *models.Project) bool {
	if user == nil || project == nil {
		return false
	}
	if roleSeesAllProjects(user.Role) {
		return true
	}
	if !roleCanReadProjectData(user.Role) || strings.TrimSpace(user.ID) == "" {
		return false
	}
	if project.OwnerID == user.ID {
		return true
	}
	if h.DB != nil {
		var explicitMemberCount int64
		h.DB.Model(&models.ProjectMember{}).Where("project_id = ? AND user_id = ?", project.ID, user.ID).Count(&explicitMemberCount)
		if explicitMemberCount > 0 {
			return true
		}
	}
	if user.Role == models.RoleDeptAdmin {
		return user.DepartmentID != nil && project.DepartmentID != nil &&
			strings.TrimSpace(*user.DepartmentID) != "" && *user.DepartmentID == *project.DepartmentID
	}
	return false
}

// canViewFindingDetail decides access to finding details, code snippets and
// report bodies of project.
func (h *Handler) canViewFindingDetail(c *gin.Context, project *models.Project) bool {
	return roleCanViewFindingDetail(middleware.GetUserRole(c)) && h.canAccessProject(c, project)
}

// canAuditFindingProject decides whether the request user may run the
// finding audit (review, confirm/reject, close false positives, status,
// review comments) on findings of project. security_officer may on every
// project; project writers need write access to the project.
func (h *Handler) canAuditFindingProject(c *gin.Context, project *models.Project) bool {
	if project == nil {
		return false
	}
	role := middleware.GetUserRole(c)
	if !roleCanAuditFindings(role) {
		return false
	}
	if role == models.RoleSecurityOfficer {
		return true
	}
	return h.canWriteProject(c, project)
}

// securityOfficerFindingFields are the finding fields security_officer may
// change through the audit endpoints: the verdict, its severity rating and
// its reasoning, not the finding's content.
var securityOfficerFindingFields = map[string]bool{"status": true, "severity": true, "confidence": true, "review_comment": true}

// securityOfficerFieldsMessage is the 403 message when security_officer
// sends a field outside securityOfficerFindingFields.
const securityOfficerFieldsMessage = "安全运营只能修改漏洞状态、严重级别、置信度和复核意见"

// restrictedAuditFields returns the payload keys role may not change through
// a finding audit endpoint (empty when everything is allowed).
func restrictedAuditFields(role string, keys []string) []string {
	if role != models.RoleSecurityOfficer {
		return nil
	}
	var denied []string
	for _, key := range keys {
		if !securityOfficerFindingFields[key] {
			denied = append(denied, key)
		}
	}
	return denied
}

// auditorDepartmentID returns the department an auditor is bound to, or ""
// when role is not auditor or the auditor has no department (global).
func (h *Handler) auditorDepartmentID(role, userID string) string {
	if role != models.RoleAuditor {
		return ""
	}
	return h.userDepartmentID(userID)
}

// scopeByDepartmentProjects restricts query so column (a project id column)
// is a project of department deptID.
func scopeByDepartmentProjects(query, db *gorm.DB, deptID, column string) *gorm.DB {
	sub := db.Session(&gorm.Session{NewDB: true}).Table("projects AS dp").Select("dp.id").Where("dp.department_id = ?", deptID)
	return query.Where(column+" IN (?)", sub)
}

// Statistics scopes reported in the "scope" field of statistics responses.
const (
	statsScopeGlobal     = "global"
	statsScopeDepartment = "department"
	statsScopeVisible    = "scoped"
)

// statsScope decides how counts are scoped for the request user: global for
// super_admin, security_officer and department-less auditors; the auditor's
// department projects for a department-bound auditor; the visible projects
// (access_scope) for everyone else. apply restricts a query on a project id
// column; deptID is set only for the department scope.
func (h *Handler) statsScope(role, userID string) (scope, deptID string, apply func(query *gorm.DB, column string) *gorm.DB) {
	if deptID = h.auditorDepartmentID(role, userID); deptID != "" {
		return statsScopeDepartment, deptID, func(query *gorm.DB, column string) *gorm.DB {
			return scopeByDepartmentProjects(query, h.DB, deptID, column)
		}
	}
	if roleFindingStatsGlobal(role) {
		return statsScopeGlobal, "", func(query *gorm.DB, _ string) *gorm.DB { return query }
	}
	return statsScopeVisible, "", func(query *gorm.DB, column string) *gorm.DB {
		return h.scopeByProjectColumn(query, role, userID, column)
	}
}
