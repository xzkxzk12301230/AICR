package scan

import "strings"

func semanticJavaGlobalControl(c *semanticClass, m *semanticMethod, header, classHeader string) bool {
	parents := strings.ToLower(strings.Join(c.parents, " "))
	switch m.name {
	case "doFilter", "doFilterInternal", "preHandle", "addInterceptors", "addFilter", "addFilterBefore", "addFilterAfter":
		return textContainsAny(parents, "Filter", "Interceptor", "WebMvcConfigurer") || strings.Contains(classHeader, "@WebFilter")
	}
	if textContainsAny(strings.ToLower(header), "@Around", "@Before", "@After") && strings.Contains(classHeader, "@Aspect") {
		return true
	}
	// Capture actual bean/registration source, not a filename containing tenant.
	code := semanticMethodSource(m)
	return strings.Contains(header, "@Bean") && textContainsAny(strings.ToLower(code), "FilterRegistrationBean", "ServletRegistrationBean", "PaginationInterceptor", "TenantLineInnerInterceptor", "TenantHandler", "MybatisPlusInterceptor")
}
