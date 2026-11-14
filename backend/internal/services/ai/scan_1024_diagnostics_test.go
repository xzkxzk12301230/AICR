package ai

import (
	"reflect"
	"strings"
	"testing"
)

func TestScan1024CallerGapsRemainDistinctInWarning(t *testing.T) {
	results := []BusinessChainResult{
		{Status: "incomplete", Gaps: []string{"no_new_chain_source", "reference_not_found:updateByExample:Service.java"},
			LookupReviews: []BusinessChainLookupReview{{Missing: []string{"reference_not_found:find:Other.java", "reference_search_ambiguous:updateByExample:"}}}},
		{Status: "incomplete", Gaps: []string{"invalid_check_contract", "ambiguous_java_declaration:Mapper.find", "chain_navigation_window"}},
		{Status: "completed", Gaps: []string{"reference_not_found:obsolete"}},
	}
	counts, text := businessChainIncompleteDetails(results)
	want := map[string]int{"reference_not_found": 1, "reference_search_ambiguous": 1, "ambiguous_java_declaration": 1, "chain_navigation_window": 1}
	if !reflect.DeepEqual(counts, want) || strings.Contains(text, "其他源码或导航缺口") || strings.Contains(text, "Service.java") {
		t.Fatalf("specific lookup causes were hidden or counted per occurrence: %v; %s", counts, text)
	}
	primary, _ := businessChainIncompleteSummary(results)
	if !reflect.DeepEqual(primary, map[string]int{"no_new": 1, "contract": 1}) {
		t.Fatalf("detail categories changed primary job totals: %v", primary)
	}
}
