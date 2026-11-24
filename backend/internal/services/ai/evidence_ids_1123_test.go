package ai

import (
	"strings"
	"testing"
)

func TestResolveEvidenceNodeSameFileSiblingPageAutoRebind(t *testing.T) {
	makePage := func(file string, start, end int, specialLine int, specialCode string) RepositorySourceReference {
		var lines []string
		for ln := start; ln <= end; ln++ {
			if ln == specialLine {
				lines = append(lines, specialCode)
			} else {
				lines = append(lines, "doWork();")
			}
		}
		return RepositorySourceReference{
			FilePath: file,
			Line:     start,
			EndLine:  end,
			Code:     strings.Join(lines, "\n"),
		}
	}

	t.Run("jshERP DepotHeadService:420 citing page 421..480 ID rebinds to sibling 380..420", func(t *testing.T) {
		sib := makePage("jshERP-boot/src/main/java/com/jsh/erp/service/depotHead/DepotHeadService.java", 380, 420, 420, "return depotHeadMapperEx.selectByConditionDepotHead(type);")
		page := makePage(sib.FilePath, 421, 480, 0, "")
		refs := []RepositorySourceReference{sib, page}
		node := FindingChainNode{
			Role:         "sink",
			EvidenceID:   sourceEvidenceID(page),
			EvidenceLine: 420,
		}
		if !resolveEvidenceNode(&node, refs) {
			t.Fatalf("expected sibling-page auto-rebind, got false: %+v", node)
		}
		if node.EvidenceID != sourceEvidenceID(sib) || node.FilePath != sib.FilePath || node.Line != 420 || node.EvidenceOffset != 40 || node.Evidence != "return depotHeadMapperEx.selectByConditionDepotHead(type);" {
			t.Fatalf("unexpected rebound node: %+v", node)
		}
	})

	t.Run("jshERP DepotItemService:685 citing page 560..619 ID rebinds to sibling 620..690", func(t *testing.T) {
		page := makePage("jshERP-boot/src/main/java/com/jsh/erp/service/depotItem/DepotItemService.java", 560, 619, 0, "")
		sib := makePage(page.FilePath, 620, 690, 685, "depotItemMapperEx.updateByPrimaryKeySelective(item);")
		refs := []RepositorySourceReference{page, sib}
		node := FindingChainNode{
			Role:         "effect",
			EvidenceID:   sourceEvidenceID(page),
			EvidenceLine: 685,
		}
		if !resolveEvidenceNode(&node, refs) {
			t.Fatalf("expected sibling-page auto-rebind for DepotItemService:685, got false")
		}
		if node.EvidenceID != sourceEvidenceID(sib) || node.Line != 685 || node.EvidenceOffset != 65 || node.Evidence != "depotItemMapperEx.updateByPrimaryKeySelective(item);" {
			t.Fatalf("unexpected rebound node: %+v", node)
		}
	})

	t.Run("monica ImportVCard.php:246 citing page 181..240 ID rebinds to sibling 241..300", func(t *testing.T) {
		page := makePage("app/Services/Contact/VCard/ImportVCard.php", 181, 240, 0, "")
		sib := makePage(page.FilePath, 241, 300, 246, "$contact->save();")
		refs := []RepositorySourceReference{page, sib}
		node := FindingChainNode{
			Role:         "commit",
			EvidenceID:   sourceEvidenceID(page),
			EvidenceLine: 246,
		}
		if !resolveEvidenceNode(&node, refs) {
			t.Fatalf("expected sibling-page auto-rebind for ImportVCard.php:246, got false")
		}
		if node.EvidenceID != sourceEvidenceID(sib) || node.Line != 246 || node.EvidenceOffset != 5 || node.Evidence != "$contact->save();" {
			t.Fatalf("unexpected rebound node: %+v", node)
		}
	})

	t.Run("strict security guards reject conflicts ambiguity blank lines truncation cross-file and invented IDs", func(t *testing.T) {
		page := makePage("Service.php", 1, 60, 0, "")
		sib := makePage("Service.php", 100, 150, 120, "")
		sibBlank := makePage("Service.php", 100, 150, 121, "   ")
		_ = sib
		refs := []RepositorySourceReference{page, sibBlank}

		// Blank line on sibling page must be rejected.
		blankNode := FindingChainNode{EvidenceID: sourceEvidenceID(page), EvidenceLine: 121}
		if resolveEvidenceNode(&blankNode, refs) {
			t.Fatal("accepted blank line on sibling page")
		}

		// Conflicting Evidence quote must be rejected.
		conflictQuote := FindingChainNode{EvidenceID: sourceEvidenceID(page), EvidenceLine: 120, Evidence: "inventedCall();"}
		if resolveEvidenceNode(&conflictQuote, refs) {
			t.Fatal("accepted conflicting quote on sibling page")
		}

		// Conflicting Line must be rejected.
		conflictLine := FindingChainNode{EvidenceID: sourceEvidenceID(page), EvidenceLine: 120, Line: 122}
		if resolveEvidenceNode(&conflictLine, refs) {
			t.Fatal("accepted conflicting Line vs EvidenceLine")
		}

		// Conflicting FilePath must be rejected.
		conflictPath := FindingChainNode{EvidenceID: sourceEvidenceID(page), FilePath: "Other.php", EvidenceLine: 120}
		if resolveEvidenceNode(&conflictPath, refs) {
			t.Fatal("accepted conflicting FilePath")
		}

		// Non-zero legacy offset must not trigger sibling rebinding.
		nonZeroOffset := FindingChainNode{EvidenceID: sourceEvidenceID(page), EvidenceLine: 120, EvidenceOffset: 2}
		if resolveEvidenceNode(&nonZeroOffset, refs) {
			t.Fatal("accepted non-zero offset for cross-page citation")
		}

		// Truncated sibling page must be rejected.
		truncSib := sibBlank
		truncSib.Truncated = true
		truncNode := FindingChainNode{EvidenceID: sourceEvidenceID(page), EvidenceLine: 120}
		if resolveEvidenceNode(&truncNode, []RepositorySourceReference{page, truncSib}) {
			t.Fatal("accepted truncated sibling page")
		}

		// Ambiguous overlapping sibling pages must be rejected.
		sibA := makePage("Service.php", 100, 150, 120, "realCall();")
		sibB := makePage("Service.php", 110, 160, 120, "realCall();")
		ambigNode := FindingChainNode{EvidenceID: sourceEvidenceID(page), EvidenceLine: 120}
		if resolveEvidenceNode(&ambigNode, []RepositorySourceReference{page, sibA, sibB}) {
			t.Fatal("accepted ambiguous overlapping sibling pages")
		}

		// Cross-file page must be rejected.
		otherFile := makePage("Other.php", 100, 150, 120, "realCall();")
		crossFile := FindingChainNode{EvidenceID: sourceEvidenceID(page), EvidenceLine: 120}
		if resolveEvidenceNode(&crossFile, []RepositorySourceReference{page, otherFile}) {
			t.Fatal("accepted cross-file sibling page")
		}

		// Fabricated ID "invented" must still be rejected.
		invented := FindingChainNode{EvidenceID: "invented", FilePath: "Service.php", EvidenceLine: 120, Evidence: "realCall();"}
		if resolveEvidenceNode(&invented, []RepositorySourceReference{page, sibA}) {
			t.Fatal("accepted fabricated evidence_id \"invented\"")
		}
	})
}
