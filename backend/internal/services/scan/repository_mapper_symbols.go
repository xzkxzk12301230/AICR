package scan

import "strings"

// MyBatis identifies statements by namespace and ID, including when the Java
// interface is absent. Accept Class.method / Class#method / Class::method only
// against that exact namespace; never match just the suffix of another class.
func mapperEvidenceSymbolMatches(requested, bound string) bool {
	namespace, method, ok := strings.Cut(bound, "#")
	if !ok {
		return false
	}
	callable, ok := parseJavaEvidenceCallable(requested)
	if !ok || callable.signature || callable.class == "" || callable.method != method {
		return false
	}
	return callable.class == namespace || callable.class == semanticSimpleType(namespace)
}
