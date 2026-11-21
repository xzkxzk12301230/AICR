package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestSemanticCallersLaravelServiceBoundResolutionWithoutAmbiguity(t *testing.T) {
	fixture := map[string]string{
		"app/Interfaces/ServiceInterface.php": `<?php
namespace App\Interfaces;
interface ServiceInterface {
    public function execute(array $data);
}
`,
		"app/Services/BaseService.php": `<?php
namespace App\Services;
abstract class BaseService {
    protected function validateRules(array $data): void {}
}
`,
		"app/Services/QueuableService.php": `<?php
namespace App\Services;
use App\Interfaces\ServiceInterface;
abstract class QueuableService extends BaseService implements ServiceInterface {
    public function __construct(public ?array $data = null) {}
    public function handle(): void {
        $this->execute($this->data ?? []);
    }
}
`,
		"app/Domains/Contact/ManageMoodTrackingEvents/Services/UpdateMoodTrackingEvent.php": `<?php
namespace App\Domains\Contact\ManageMoodTrackingEvents\Services;
use App\Interfaces\ServiceInterface;
use App\Services\QueuableService;
class UpdateMoodTrackingEvent extends QueuableService implements ServiceInterface {
    public function execute(array $data): void {
        $this->validateRules($data);
    }
}
`,
		"app/Domains/Contact/ManageMoodTrackingEvents/Web/Controllers/MoodController.php": `<?php
namespace App\Domains\Contact\ManageMoodTrackingEvents\Web\Controllers;
use App\Domains\Contact\ManageMoodTrackingEvents\Services\UpdateMoodTrackingEvent;
use Illuminate\Support\Facades\Bus;
class MoodController {
    public function viaNewNoParens(array $data): void {
        (new UpdateMoodTrackingEvent)->execute($data);
    }
    public function viaNewWithArgs(array $data): void {
        (new UpdateMoodTrackingEvent($data))->execute($data);
    }
    public function viaApp(array $data): void {
        app(UpdateMoodTrackingEvent::class)->execute($data);
    }
    public function viaDispatch(array $data): void {
        UpdateMoodTrackingEvent::dispatch($data);
    }
    public function viaDispatchSync(array $data): void {
        UpdateMoodTrackingEvent::dispatchSync($data);
    }
    public function viaDispatchHelper(array $data): void {
        dispatch(new UpdateMoodTrackingEvent($data));
    }
    public function viaBusDispatch(array $data): void {
        Bus::dispatchSync(new UpdateMoodTrackingEvent($data));
    }
}
`,
		"app/Domains/Contact/ManageMoodTrackingEvents/Api/MoodApiController.php": `<?php
namespace App\Domains\Contact\ManageMoodTrackingEvents\Api;
class MoodApiController {
    public function viaFQCN(array $data): void {
        \App\Domains\Contact\ManageMoodTrackingEvents\Services\UpdateMoodTrackingEvent::dispatch($data);
    }
    public function viaFQCNNew(array $data): void {
        (new \App\Domains\Contact\ManageMoodTrackingEvents\Services\UpdateMoodTrackingEvent)->execute($data);
    }
}
`,
		"app/Domains/Contact/DavClient/Services/UnrelatedDavClient.php": `<?php
namespace App\Domains\Contact\DavClient\Services;
use App\Services\Service01;
class UnrelatedDavClient {
    public function runUnbound($unknown, array $data): void {
        $unknown->execute($data);
    }
    public function runFluent($sub, array $data): void {
        app(Service01::class)->withSubscription($sub)->execute($data);
    }
}
`,
	}
	for i := 1; i <= 10; i++ {
		fixture[fmt.Sprintf("app/Services/Service%02d.php", i)] = fmt.Sprintf(`<?php
namespace App\Services;
use App\Interfaces\ServiceInterface;
class Service%02d extends QueuableService implements ServiceInterface {
    public function withSubscription($sub): self { return $this; }
    public function execute(array $data): void {
        $this->validateRules($data);
    }
}
`, i)
	}

	root, files, index := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, index)

	req := ai.EvidenceRequest{
		Kind:     "callers",
		Symbol:   `App\Domains\Contact\ManageMoodTrackingEvents\Services\UpdateMoodTrackingEvent#execute`,
		FilePath: "app/Domains/Contact/ManageMoodTrackingEvents/Services/UpdateMoodTrackingEvent.php",
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{req})
	if !out.Complete {
		t.Fatalf("expected bound Laravel service callers to complete cleanly, got missing=%v feedback=%v", out.Missing, out.Feedback)
	}
	if strings.Contains(strings.Join(out.Missing, ","), "reference_dispatch_ambiguous") {
		t.Fatalf("bound Laravel service callers must not emit reference_dispatch_ambiguous: %+v", out.Missing)
	}
	if len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "supplied" {
		t.Fatalf("expected status=supplied, got %+v", out.RequestStatuses)
	}
	if v := r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{req}, out); len(v) > 0 {
		t.Fatalf("unexpected lookup violations: %+v", v)
	}

	foundMethods := map[string]bool{}
	for _, ref := range out.References {
		if strings.Contains(ref.FilePath, "UnrelatedDavClient.php") {
			t.Fatalf("unrelated unbound caller leaked into bound Laravel service callers: %+v", ref)
		}
		foundMethods[ref.Symbol] = true
	}
	for _, want := range []string{
		"MoodController#viaNewNoParens",
		"MoodController#viaNewWithArgs",
		"MoodController#viaApp",
		"MoodController#viaDispatch",
		"MoodController#viaDispatchSync",
		"MoodController#viaDispatchHelper",
		"MoodController#viaBusDispatch",
		"MoodApiController#viaFQCN",
		"MoodApiController#viaFQCNNew",
	} {
		matched := false
		for sym := range foundMethods {
			if strings.Contains(sym, want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("missing expected bound caller %q; got symbols=%v", want, foundMethods)
		}
	}

	// Fluent-chained app(Service01::class)->withSubscription($sub)->execute($data)
	// should resolve cleanly to Service01#execute without reference_dispatch_ambiguous.
	reqFluent := ai.EvidenceRequest{
		Kind:     "callers",
		Symbol:   `App\Services\Service01#execute`,
		FilePath: "app/Services/Service01.php",
	}
	outFluent := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{reqFluent})
	if strings.Contains(strings.Join(outFluent.Missing, ","), "reference_dispatch_ambiguous") {
		t.Fatalf("fluent-chained app(Service01::class)->withSubscription()->execute() should not be ambiguous: %+v", outFluent)
	}
	foundFluent := false
	for _, ref := range outFluent.References {
		if strings.Contains(ref.Symbol, "UnrelatedDavClient#runFluent") {
			foundFluent = true
		}
	}
	if !foundFluent {
		t.Fatalf("expected fluent-chained caller UnrelatedDavClient#runFluent for Service01#execute, got %+v", outFluent.References)
	}
}

func TestSemanticCallersLaravelUnboundPrefersClassReferencingFiles(t *testing.T) {
	baseFixture := map[string]string{
		"app/Services/UnusedService.php": `<?php
namespace App\Services;
class UnusedService {
    public function execute(array $data): void {}
}
`,
		"app/Dav/UnrelatedDav.php": `<?php
namespace App\Dav;
class UnrelatedDav {
    public function sync($handler, array $data): void {
        $handler->execute($data);
    }
}
`,
	}
	for i := 1; i <= 10; i++ {
		baseFixture[fmt.Sprintf("app/Services/Other%02d.php", i)] = fmt.Sprintf(`<?php
namespace App\Services;
class Other%02d {
    public function execute(array $data): void {}
}
`, i)
	}

	// Part A: No file imports or mentions UnusedService; unrelated UnrelatedDav->execute()
	// must NOT trigger reference_dispatch_ambiguous for qualified UnusedService#execute.
	root, files, index := semanticFixture(t, baseFixture)
	r := newRepositoryEvidenceResolver(root, files, index)
	req := ai.EvidenceRequest{
		Kind:     "callers",
		Symbol:   `App\Services\UnusedService#execute`,
		FilePath: "app/Services/UnusedService.php",
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{req})
	if strings.Contains(strings.Join(out.Missing, ","), "reference_dispatch_ambiguous") || len(out.References) != 0 {
		t.Fatalf("unrelated unbound execute() leaked into UnusedService#execute: refs=%d missing=%v", len(out.References), out.Missing)
	}
	if !strings.Contains(strings.Join(out.Missing, ","), "reference_not_found") {
		t.Fatalf("expected reference_not_found when no file references UnusedService, got %+v", out.Missing)
	}

	// Part B: A controller imports UnusedService and invokes $svc->execute($data)
	// via an untyped local. Prefer only that file, labelled unbound.
	withRef := map[string]string{}
	for k, v := range baseFixture {
		withRef[k] = v
	}
	withRef["app/Controllers/FeatureController.php"] = `<?php
namespace App\Controllers;
use App\Services\UnusedService;
class FeatureController {
    public function handle(array $data): void {
        $svc = $this->resolveHelper();
        $svc->execute($data);
    }
    private function resolveHelper() { return null; }
}
`
	root2, files2, index2 := semanticFixture(t, withRef)
	r2 := newRepositoryEvidenceResolver(root2, files2, index2)
	out2 := r2.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{req})
	if len(out2.References) != 1 || out2.References[0].FilePath != "app/Controllers/FeatureController.php" {
		t.Fatalf("expected only FeatureController.php as class-aware unbound navigation, got %+v", out2.References)
	}
	if !strings.Contains(out2.References[0].Applicability, "unbound") || !strings.Contains(strings.Join(out2.Missing, ","), "reference_dispatch_ambiguous") {
		t.Fatalf("class-aware unbound navigation must stay labelled unbound/ambiguous: %+v", out2)
	}
}

func TestCallersJavaZeroLexicalReferencesFeedback(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"src/main/java/com/jsh/erp/utils/FileUtils.java": `package com.jsh.erp.utils;
import java.io.File;
public class FileUtils {
    public static void delFileOrFolder(String path) {
        delFileOrFolder(new File(path));
    }
    public static void delFileOrFolder(File file) {
        file.delete();
    }
}
`,
		"src/main/java/com/jsh/erp/utils/ExcelUtils.java": `package com.jsh.erp.utils;
public class ExcelUtils {
    public static String getPathByFileName(String name) {
        return "/tmp/" + name;
    }
}
`,
		"src/main/java/com/jsh/erp/service/CleanupService.java": `package com.jsh.erp.service;
public class CleanupService {
    // delFileOrFolder("/tmp/old");
    /* ExcelUtils.getPathByFileName("a.xls"); */
    public String note() {
        return "delFileOrFolder(path) and getPathByFileName(name)";
    }
}
`,
		"src/main/webapp/admin.jsp": `<%-- FileUtils.delFileOrFolder(reqPath); --%>
<!-- ExcelUtils.getPathByFileName(name); -->
<div>ok</div>
`,
		"src/main/resources/mapper/ExcelMapper.xml": `<?xml version="1.0"?>
<mapper namespace="com.jsh.erp.datasource.mappers.ExcelMapper">
    <!-- delFileOrFolder(x) -->
    <select id="getPathByFileName">SELECT 1</select>
</mapper>
`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)

	const wantNote = "全仓其余已选源码中未发现该符号的词法调用引用（lexical_references=0）；仅反映静态源码范围，若存在反射或外部调用需另行核验。"

	for _, req := range []ai.EvidenceRequest{
		{
			Kind:     "callers",
			Symbol:   "com.jsh.erp.utils.FileUtils#delFileOrFolder(String)",
			FilePath: "src/main/java/com/jsh/erp/utils/FileUtils.java",
		},
		{
			Kind:     "callers",
			Symbol:   "com.jsh.erp.utils.ExcelUtils#getPathByFileName",
			FilePath: "src/main/java/com/jsh/erp/utils/ExcelUtils.java",
		},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{req})
		if out.Complete || len(out.References) != 0 {
			t.Fatalf("%s: expected 0 references and Complete=false, got %+v", req.Symbol, out)
		}
		if !strings.Contains(strings.Join(out.Missing, ","), "reference_not_found") {
			t.Fatalf("%s: expected reference_not_found, got %v", req.Symbol, out.Missing)
		}
		if !strings.Contains(strings.Join(out.Feedback, "\n"), wantNote) {
			t.Fatalf("%s: missing lexical_references=0 note in feedback: %v", req.Symbol, out.Feedback)
		}
		if v := r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{req}, out); len(v) > 0 {
			t.Fatalf("%s: unexpected lookup violations: %+v", req.Symbol, v)
		}
	}
}

func TestCallersJavaLexicalFallbackForSpringComponentUnresolvedReceiver(t *testing.T) {
	fixture := map[string]string{
		"src/main/java/com/jsh/erp/service/OrgaUserRelService.java": `package com.jsh.erp.service;
public class OrgaUserRelService {
    public int updateOrgaUserRel(String obj, String request) {
        return 1;
    }
}
`,
		"src/main/java/com/jsh/erp/service/DepotItemService.java": `package com.jsh.erp.service;
public class DepotItemService {
    public int insertDepotItem(String obj, String request) {
        return 1;
    }
}
`,
		"src/main/java/com/jsh/erp/service/orgaUserRel/OrgaUserRelComponent.java": `package com.jsh.erp.service.orgaUserRel;
import com.jsh.erp.service.ICommonService;
public class OrgaUserRelComponent {
    private ICommonService orgaUserRelService;
    public int update(String obj, String request) {
        return orgaUserRelService.updateOrgaUserRel(obj, request);
    }
}
`,
		"src/main/java/com/jsh/erp/service/depotItem/DepotItemComponent.java": `package com.jsh.erp.service.depotItem;
public class DepotItemComponent {
    private Object helper;
    public void runAsync(String obj, String request) {
        Runnable r = () -> helper.insertDepotItem(obj, request);
    }
}
`,
		"src/main/java/com/jsh/erp/service/CommentOnly.java": `package com.jsh.erp.service;
public class CommentOnly {
    // updateOrgaUserRel(a, b) insertDepotItem(a, b)
    public String msg() { return "updateOrgaUserRel(a, b) insertDepotItem(a, b)"; }
}
`,
		"src/main/webapp/depot.jsp": `<%= bean.insertDepotItem(a, b) %>`,
	}
	// Add 5 more dynamic callers for insertDepotItem to verify bounded 4-window cap and *Component priority.
	for i := 1; i <= 5; i++ {
		fixture[fmt.Sprintf("src/main/java/com/jsh/erp/extra/Caller%d.java", i)] = fmt.Sprintf(`package com.jsh.erp.extra;
public class Caller%d {
    private Object svc;
    public void exec(String a, String b) {
        svc.insertDepotItem(a, b);
    }
}
`, i)
	}

	root, files, index := semanticFixture(t, fixture)
	r := newRepositoryEvidenceResolver(root, files, index)

	// 1. *Component invoking OrgaUserRelService#updateOrgaUserRel via unindexed interface receiver
	reqOrga := ai.EvidenceRequest{
		Kind:     "callers",
		Symbol:   "com.jsh.erp.service.OrgaUserRelService#updateOrgaUserRel",
		FilePath: "src/main/java/com/jsh/erp/service/OrgaUserRelService.java",
	}
	outOrga := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{reqOrga})
	if outOrga.Complete || !strings.Contains(strings.Join(outOrga.Missing, ","), "reference_dispatch_ambiguous") {
		t.Fatalf("lexical/unbound fallback must report Complete=false & reference_dispatch_ambiguous: %+v", outOrga)
	}
	if len(outOrga.References) != 1 || !strings.HasSuffix(outOrga.References[0].FilePath, "OrgaUserRelComponent.java") {
		t.Fatalf("expected OrgaUserRelComponent.java lexical caller, got %+v", outOrga.References)
	}
	if !strings.Contains(outOrga.References[0].Applicability, "unbound") || !strings.Contains(outOrga.References[0].Applicability, "lexical") || !strings.Contains(outOrga.References[0].Applicability, "not a proven call binding") {
		t.Fatalf("lexical fallback missing clear unbound/lexical disclaimer: %+v", outOrga.References[0].Applicability)
	}
	if v := r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{reqOrga}, outOrga); len(v) > 0 {
		t.Fatalf("unexpected lookup violations for OrgaUserRelService: %+v", v)
	}

	// 2. *Component lambda + JSP + 5 extra dynamic callers for DepotItemService#insertDepotItem
	// must cap at 4 bounded windows and prioritize *Component (and JSP) while skipping comments/strings.
	reqDepot := ai.EvidenceRequest{
		Kind:     "callers",
		Symbol:   "com.jsh.erp.service.DepotItemService#insertDepotItem",
		FilePath: "src/main/java/com/jsh/erp/service/DepotItemService.java",
	}
	outDepot := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{reqDepot})
	if outDepot.Complete || !strings.Contains(strings.Join(outDepot.Missing, ","), "reference_dispatch_ambiguous") {
		t.Fatalf("DepotItemService lexical fallback must stay ambiguous/incomplete: %+v", outDepot)
	}
	if len(outDepot.References) != javaLexicalCallerMaxWindows {
		t.Fatalf("expected exactly %d bounded navigation windows, got %d: %+v", javaLexicalCallerMaxWindows, len(outDepot.References), outDepot.References)
	}
	if !strings.HasSuffix(outDepot.References[0].FilePath, "DepotItemComponent.java") {
		t.Fatalf("expected DepotItemComponent.java to be prioritized first, got %+v", outDepot.References[0])
	}
	foundJSP := false
	for _, ref := range outDepot.References {
		if strings.Contains(ref.FilePath, "CommentOnly.java") {
			t.Fatalf("comment/string occurrence must not be returned as lexical caller: %+v", ref)
		}
		if !strings.Contains(ref.Applicability, "unbound") || !strings.Contains(ref.Applicability, "lexical") || !strings.Contains(ref.Applicability, "not a proven call binding") {
			t.Fatalf("lexical fallback missing clear disclaimer: %+v", ref.Applicability)
		}
		if strings.HasSuffix(ref.FilePath, "depot.jsp") {
			foundJSP = true
		}
	}
	if !foundJSP {
		t.Fatalf("expected depot.jsp lexical caller within 4-window cap, got %+v", outDepot.References)
	}
	if v := r.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{reqDepot}, outDepot); len(v) > 0 {
		t.Fatalf("unexpected lookup violations for DepotItemService: %+v", v)
	}
}
