package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestVueComponentNameOptionSatisfiesLookupInvariant(t *testing.T) {
	var b strings.Builder
	b.WriteString("<template>\n  <div>\n")
	for i := 0; i < 70; i++ {
		b.WriteString("    <p>row</p>\n")
	}
	b.WriteString("  </div>\n</template>\n<script>\nexport default {\n  name: \"OrganizationList\",\n  data() {\n    return { list: [] }\n  }\n}\n</script>\n")
	vuePath := "frontend/src/views/system/OrganizationList.vue"
	root, files, index := semanticFixture(t, map[string]string{vuePath: b.String()})
	resolver := newRepositoryEvidenceResolver(root, files, index)

	req := ai.EvidenceRequest{Kind: "source", FilePath: vuePath, Line: 1, Symbol: "OrganizationList"}
	res := resolver.resolve(context.Background(), ai.FindingInput{FilePath: vuePath, LineNumber: 1}, []ai.EvidenceRequest{req})
	violations := resolver.lookupViolations(ai.FindingInput{FilePath: vuePath, LineNumber: 1}, []ai.EvidenceRequest{req}, res)
	if len(violations) > 0 {
		t.Fatalf("unexpected lookup violations for .vue name option: %+v", violations)
	}
	found := false
	for _, ref := range res.References {
		if strings.Contains(ref.Code, `name: "OrganizationList"`) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected delivered source to contain component name option, got: %+v", res.References)
	}
}

func TestJavaWildcardImportsResolveCrossPackageCalls(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"src/com/jsh/erp/service/UserService.java": `package com.jsh.erp.service;
public class UserService {
    public int insertUser(String name) { return 1; }
}
`,
		"src/com/jsh/erp/utils/Tools.java": `package com.jsh.erp.utils;
public class Tools {
    public static String getTenantIdByToken(String token) { return token; }
}
`,
		"src/com/jsh/erp/a/Dup.java": `package com.jsh.erp.a;
public class Dup { public void run() {} }
`,
		"src/com/jsh/erp/b/Dup.java": `package com.jsh.erp.b;
public class Dup { public void run() {} }
`,
		"src/com/jsh/erp/controller/SamePkg.java": `package com.jsh.erp.controller;
public class SamePkg { public void ping() {} }
`,
		"src/com/jsh/erp/service/SamePkg.java": `package com.jsh.erp.service;
public class SamePkg { public void ping() {} }
`,
		"src/com/jsh/erp/controller/UserController.java": `package com.jsh.erp.controller;
import com.jsh.erp.service.*;
import com.jsh.erp.utils.*;
import com.jsh.erp.a.*;
import com.jsh.erp.b.*;
public class UserController {
    private UserService userService;
    private Dup dup;
    private SamePkg samePkg;
    public void add(String name, String token) {
        userService.insertUser(name);
        Tools.getTenantIdByToken(token);
        dup.run();
        samePkg.ping();
    }
}
`,
	})
	_ = root
	_ = files
	var addMethod *semanticMethod
	for _, m := range index.methodsByFile["src/com/jsh/erp/controller/UserController.java"] {
		if m.name == "add" {
			addMethod = m
			break
		}
	}
	if addMethod == nil {
		t.Fatal("UserController#add not indexed")
	}
	byName := map[string]*semanticCall{}
	for _, c := range addMethod.calls {
		byName[c.name] = c
	}
	for _, want := range []struct {
		callName string
		target   string
	}{
		{"insertUser", "com.jsh.erp.service.UserService#insertUser"},
		{"getTenantIdByToken", "com.jsh.erp.utils.Tools#getTenantIdByToken"},
		{"ping", "com.jsh.erp.controller.SamePkg#ping"},
	} {
		c := byName[want.callName]
		if c == nil || len(c.targets) != 1 || c.resolution != "resolved_receiver_and_signature" || !strings.HasPrefix(c.targets[0].id, want.target) {
			t.Fatalf("call %s = %+v, want unique target %s", want.callName, c, want.target)
		}
	}
	if dupCall := byName["run"]; dupCall == nil || len(dupCall.targets) != 0 {
		t.Fatalf("ambiguous wildcard import should remain unresolved, got: %+v", dupCall)
	}
}

func TestJavaOverloadDisambiguationForFileAndArrayElement(t *testing.T) {
	_, _, index := semanticFixture(t, map[string]string{
		"src/com/jsh/erp/utils/FileUtils.java": `package com.jsh.erp.utils;
import java.io.File;
public class FileUtils {
    public static void delFileOrFolder(String path) {
        File file = new File(path);
        delFileOrFolder(file);
    }
    public static void delFileOrFolder(File file) {
        File[] sub = file.listFiles();
        for (int i = 0; i < sub.length; i++) {
            delFileOrFolder(sub[i]);
        }
    }
}
`,
	})
	methods := index.methodsByFile["src/com/jsh/erp/utils/FileUtils.java"]
	if len(methods) != 2 {
		t.Fatalf("expected 2 overloads, got %d", len(methods))
	}
	for _, m := range methods {
		foundRecursive := false
		for _, c := range m.calls {
			if c.name != "delFileOrFolder" {
				continue
			}
			foundRecursive = true
			if len(c.targets) != 1 || c.resolution != "resolved_receiver_and_signature" {
				t.Fatalf("in %s: delFileOrFolder call ambiguous/unresolved: targets=%d res=%s argTypes=%v", m.id, len(c.targets), c.resolution, c.argTypes)
			}
			if len(c.targets[0].params) != 1 || c.targets[0].params[0].Type != "File" {
				t.Fatalf("in %s: expected target param File, got %+v", m.id, c.targets[0].params)
			}
		}
		if !foundRecursive {
			t.Fatalf("missing recursive delFileOrFolder call in %s", m.id)
		}
	}
}

func TestSearchDeclarationsDiscoversInterfaceImplementors(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/Domains/Contact/ManageDAV/Services/VCard/ImportVCardResource.php": `<?php
namespace App\Domains\Contact\ManageDAV\Services\VCard;
interface ImportVCardResource {
    public function handle(): void;
}
`,
		"app/Domains/Contact/ManageDAV/Services/VCard/ImportContact.php": `<?php
namespace App\Domains\Contact\ManageDAV\Services\VCard;
class ImportContact implements ImportVCardResource {
    public function handle(): void {}
}
`,
		"app/Domains/Contact/ManageDAV/Services/VCard/ImportGroup.php": `<?php
namespace App\Domains\Contact\ManageDAV\Services\VCard;
class ImportGroup implements ImportVCardResource {
    public function handle(): void {}
}
`,
		"app/Domains/Contact/ManageDAV/Services/VCard/UnrelatedHelper.php": `<?php
namespace App\Domains\Contact\ManageDAV\Services\VCard;
class UnrelatedHelper {
    public function noop(): void {}
}
`,
	})
	resolver := newRepositoryEvidenceResolver(root, files, index)
	req := ai.EvidenceRequest{
		Kind:     "search_declarations",
		Symbol:   "ImportVCardResource",
		FilePath: "app/Domains/Contact/ManageDAV",
	}
	targets, gaps := resolver.discoverEvidenceTargets(context.Background(), req)
	if len(gaps) > 0 {
		t.Fatalf("unexpected discovery gaps: %v", gaps)
	}
	seenFiles := map[string]bool{}
	for _, target := range targets {
		seenFiles[target.FilePath] = true
	}
	for _, want := range []string{
		"app/Domains/Contact/ManageDAV/Services/VCard/ImportVCardResource.php",
		"app/Domains/Contact/ManageDAV/Services/VCard/ImportContact.php",
		"app/Domains/Contact/ManageDAV/Services/VCard/ImportGroup.php",
	} {
		if !seenFiles[want] {
			t.Fatalf("expected %s in discovered targets, got %+v", want, targets)
		}
	}
	if seenFiles["app/Domains/Contact/ManageDAV/Services/VCard/UnrelatedHelper.php"] {
		t.Fatalf("unrelated class must not be discovered: %+v", targets)
	}
	res := resolver.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{req})
	if violations := resolver.lookupViolations(ai.FindingInput{}, []ai.EvidenceRequest{req}, res); len(violations) > 0 {
		t.Fatalf("unexpected lookup violations for interface implementor discovery: %+v", violations)
	}
}

func TestRepositoryArchitectureFactsReportsJavaSecurityAndMyBatisTenantConfig(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"pom.xml": `<project><dependencies><dependency><artifactId>mybatis-plus-boot-starter</artifactId></dependency></dependencies></project>`,
		"src/com/jsh/erp/filter/LogCostFilter.java": `package com.jsh.erp.filter;
import javax.servlet.Filter;
@WebFilter(urlPatterns = "/*")
public class LogCostFilter implements Filter {}
`,
		"src/com/jsh/erp/config/TenantConfig.java": `package com.jsh.erp.config;
@Configuration
public class TenantConfig {
    @Bean
    public PaginationInterceptor paginationInterceptor() {
        TenantSqlParser parser = new TenantSqlParser();
        return new PaginationInterceptor();
    }
}
`,
	})
	facts := newRepositoryEvidenceResolver(root, files, index).repositoryArchitectureFacts(context.Background())
	joined := strings.Join(facts, "\n")
	for _, want := range []string{
		"LogCostFilter.java",
		"HandlerInterceptor",
		"WebMvcConfigurer",
		"@Aspect",
		"Spring Security/Shiro",
		"@PreAuthorize/@Secured/@RequiresPermissions",
		"TenantConfig.java",
		"mybatis-plus",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("repositoryArchitectureFacts missing %q in:\n%s", want, joined)
		}
	}
}
