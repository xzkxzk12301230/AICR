package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestORMTableAliasAndUnderscoreNormalizedDDLLookup(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"monica/app/Models/AddressBookSubscription.php": `<?php
namespace App\Models;
class AddressBookSubscription {
    protected $table = 'addressbook_subscriptions';
    public function account() { return null; }
}
`,
		"monica/app/Models/LegacyUser.php": `<?php
namespace App\Models;
class LegacyUser {
    protected $table = 'legacy_users';
}
`,
		"jshERP/src/main/java/com/jsh/erp/entities/DepotHead.java": `package com.jsh.erp.entities;
import com.baomidou.mybatisplus.annotation.TableName;
@TableName("jsh_depot_head")
public class DepotHead {
    private Long id;
}
`,
		"jshERP/src/main/java/com/jsh/erp/entities/OrderRecord.java": `package com.jsh.erp.entities;
import javax.persistence.Table;
@Table(schema = "public", name = "t_order_master")
public class OrderRecord {
    private Long id;
}
`,
		"jshERP/sql/schema.sql": `CREATE TABLE jsh_depot_head (
    id BIGINT PRIMARY KEY,
    number VARCHAR(64) NOT NULL,
    UNIQUE KEY uk_number (number)
);
CREATE TABLE t_order_master (
    id BIGINT PRIMARY KEY,
    order_no VARCHAR(64) UNIQUE
);
`,
	})
	writeUnselected(t, root, "monica/database/migrations/2020_05_01_create_addressbook_subscriptions.php", `<?php
use Illuminate\Support\Facades\Schema;
class CreateAddressbookSubscriptionsTable {
    public function up() {
        Schema::create('addressbook_subscriptions', function ($table) {
            $table->id();
            $table->unsignedBigInteger('address_book_id');
            $table->unique(['address_book_id', 'uri']);
        });
    }
}
`)
	writeUnselected(t, root, "monica/database/migrations/2014_01_01_create_users_table.php", `<?php
use Illuminate\Support\Facades\Schema;
class CreateUsersTable {
    public function up() {
        Schema::create('users', function ($table) {
            $table->id();
            $table->string('email')->unique();
        });
    }
}
`)
	writeUnselected(t, root, "monica/database/migrations/2020_01_01_create_user_notification_channels.php", `<?php
use Illuminate\Support\Facades\Schema;
class CreateUserNotificationChannelsTable {
    public function up() {
        Schema::create('user_notification_channels', function ($table) {
            $table->id();
            $table->string('content')->unique();
        });
    }
}
`)

	r := newRepositoryEvidenceResolver(root, files, index)
	phpAnchor := ai.FindingInput{FilePath: "monica/app/Models/AddressBookSubscription.php", LineNumber: 4}
	javaAnchor := ai.FindingInput{FilePath: "jshERP/src/main/java/com/jsh/erp/entities/DepotHead.java", LineNumber: 4}

	// 1. PHP Eloquent protected $table = 'addressbook_subscriptions' resolves address_book_subscriptions.
	for _, kind := range []string{"database_constraint", "search_schema"} {
		req := ai.EvidenceRequest{Kind: kind, Symbol: "address_book_subscriptions"}
		out := r.resolve(context.Background(), phpAnchor, []ai.EvidenceRequest{req})
		foundMigration := false
		for _, ref := range out.References {
			if strings.Contains(ref.Code, "Schema::create('addressbook_subscriptions'") {
				foundMigration = true
			}
		}
		if !foundMigration {
			t.Fatalf("%s for address_book_subscriptions missed addressbook_subscriptions migration: %+v", kind, out)
		}
		if kind == "database_constraint" {
			if v := r.lookupViolations(phpAnchor, []ai.EvidenceRequest{req}, out); len(v) != 0 {
				t.Fatalf("unexpected lookup violations for ORM alias lookup: %+v", v)
			}
		}
	}

	// 2. Java MyBatis-Plus @TableName("jsh_depot_head") resolves depot_head.
	outMB := r.resolve(context.Background(), javaAnchor, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "depot_head"}})
	foundDepot := false
	for _, ref := range outMB.References {
		if strings.Contains(ref.Code, "CREATE TABLE jsh_depot_head") {
			foundDepot = true
		}
	}
	if !outMB.Complete || !foundDepot {
		t.Fatalf("@TableName alias lookup missed jsh_depot_head: %+v", outMB)
	}

	// 3. Java JPA @Table(name="t_order_master") resolves order_records.
	outJPA := r.resolve(context.Background(), javaAnchor, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "order_records"}})
	foundOrder := false
	for _, ref := range outJPA.References {
		if strings.Contains(ref.Code, "CREATE TABLE t_order_master") {
			foundOrder = true
		}
	}
	if !outJPA.Complete || !foundOrder {
		t.Fatalf("JPA @Table alias lookup missed t_order_master: %+v", outJPA)
	}

	// 4. Exact table "users" is never hijacked by LegacyUser ($table = 'legacy_users').
	outUsers := r.resolve(context.Background(), phpAnchor, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "users"}})
	foundUsers := false
	for _, ref := range outUsers.References {
		if strings.Contains(ref.Code, "Schema::create('users'") {
			foundUsers = true
		}
	}
	if !outUsers.Complete || !foundUsers {
		t.Fatalf("exact users migration was hijacked or missed: %+v", outUsers)
	}

	// 5. table.column request (user_notification_channels.content) hits the table migration,
	//    and absent table.column emits external_evidence_required:database_constraint:<table> (never column).
	outDot := r.resolve(context.Background(), phpAnchor, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "user_notification_channels.content"}})
	foundChannel := false
	for _, ref := range outDot.References {
		if strings.Contains(ref.Code, "Schema::create('user_notification_channels'") {
			foundChannel = true
		}
	}
	if !outDot.Complete || !foundChannel {
		t.Fatalf("table.column lookup missed user_notification_channels migration: %+v", outDot)
	}
	outAbsentDot := r.resolve(context.Background(), phpAnchor, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "ghost_channels.content"}})
	if !containsTestString(outAbsentDot.Missing, "external_evidence_required:database_constraint:ghost_channels") {
		t.Fatalf("absent table.column should report table ghost_channels, not column content: %+v", outAbsentDot.Missing)
	}
}

func TestProseDatabaseConstraintSymbolSanitization(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"monica/app/Services/AddContactToGroup.php": `<?php
namespace App\Services;
class AddContactToGroup {
    public function execute() { return true; }
}
`,
	})
	writeUnselected(t, root, "monica/database/migrations/2020_02_01_create_contact_group.php", `<?php
use Illuminate\Support\Facades\Schema;
class CreateContactGroupTable {
    public function up() {
        Schema::create('contact_group', function ($table) {
            $table->unsignedBigInteger('contact_id');
            $table->unsignedBigInteger('group_id');
            $table->unique(['contact_id', 'group_id']);
        });
    }
}
`)
	r := newRepositoryEvidenceResolver(root, files, index)
	anchor := ai.FindingInput{FilePath: "monica/app/Services/AddContactToGroup.php", LineNumber: 4}

	for _, prose := range []string{
		"contact_group 表是否存在 (contact_id, group_id) 的联合唯一约束",
		"whether contact_group has unique index on (contact_id, group_id)",
		"unique constraint on contact_group(contact_id, group_id)",
		"database_constraint:contact_group 唯一索引 DDL",
	} {
		out := r.resolve(context.Background(), anchor, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: prose}})
		found := false
		for _, ref := range out.References {
			if strings.Contains(ref.Code, "Schema::create('contact_group'") {
				found = true
			}
		}
		if !out.Complete || !found {
			t.Fatalf("prose symbol %q did not resolve contact_group migration: %+v", prose, out)
		}
	}

	// Absent table extracted from prose routes cleanly to external_evidence_required:database_constraint:<table>.
	outAbsent := r.resolve(context.Background(), anchor, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "whether missing_pivot_links has unique index on (a_id, b_id)"}})
	if !containsTestString(outAbsent.Missing, "external_evidence_required:database_constraint:missing_pivot_links") {
		t.Fatalf("absent table prose should emit external_evidence_required for missing_pivot_links, got: %+v", outAbsent.Missing)
	}

	// Pure prose with no table identifier must NOT invent a fake table name.
	outPureProse := r.resolve(context.Background(), anchor, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "生产环境数据库唯一索引配置"}})
	for _, m := range outPureProse.Missing {
		if strings.HasPrefix(m, "external_evidence_required:") {
			t.Fatalf("pure prose without table identifier invented external DDL target: %v", outPureProse.Missing)
		}
	}
}

func TestVueMixinConsumerFanOutCap(t *testing.T) {
	filesMap := map[string]string{
		"web/package.json": `{"_moduleAliases":{"@":"src"}}`,
		"web/src/mixins/BillListMixin.js": `export function handleBatchDelete(ids) {
  this.delete(ids);
  return billPage.loadData(ids);
}
export const BillListMixin = {
  methods: { handleBatchDelete }
};
`,
	}
	for i := 1; i <= 15; i++ {
		p := fmt.Sprintf("web/src/views/bill/BillPage%02d.vue", i)
		filesMap[p] = fmt.Sprintf(`<template><div>Bill %02d</div></template>
<script>
import { BillListMixin } from '@/mixins/BillListMixin'
function loadData(ids) {
  return fetch('/api/bill/%02d', { body: ids });
}
export default {
  name: 'BillPage%02d',
  mixins: [BillListMixin],
  methods: { loadData }
}
</script>
`, i, i, i)
	}
	root, files, index := semanticFixture(t, filesMap)
	r := newRepositoryEvidenceResolver(root, files, index)

	// 1. javascriptCallerEvidence caps .vue consumers of BillListMixin.js to vueMixinMaxVueConsumers (3).
	jsCallers := r.javascriptCallerEvidence(context.Background(), ai.FindingInput{FilePath: "web/src/mixins/BillListMixin.js"}, "web/src/mixins/BillListMixin.js", "BillListMixin")
	vueCount := 0
	for _, ref := range jsCallers {
		if strings.HasSuffix(ref.FilePath, ".vue") {
			vueCount++
		}
	}
	if vueCount != vueMixinMaxVueConsumers {
		t.Fatalf("javascriptCallerEvidence returned %d .vue consumers, want cap %d", vueCount, vueMixinMaxVueConsumers)
	}

	// 2. symbolReferenceEvidence (callers lookup) caps .vue consumers to vueMixinMaxVueConsumers (3).
	callerOut := r.resolve(context.Background(), ai.FindingInput{FilePath: "web/src/mixins/BillListMixin.js"}, []ai.EvidenceRequest{{
		Kind:     "callers",
		FilePath: "web/src/mixins/BillListMixin.js",
		Symbol:   "BillListMixin",
	}})
	if !callerOut.Complete {
		t.Fatalf("mixin callers lookup should stay bounded and complete, got missing=%v", callerOut.Missing)
	}
	vueCallerFiles := map[string]bool{}
	for _, ref := range callerOut.References {
		if strings.HasSuffix(ref.FilePath, ".vue") {
			vueCallerFiles[ref.FilePath] = true
		}
	}
	if len(vueCallerFiles) != vueMixinMaxVueConsumers {
		t.Fatalf("symbolReferenceEvidence returned %d distinct .vue files, want %d", len(vueCallerFiles), vueMixinMaxVueConsumers)
	}

	// 3. businessChainIndex job/prepare caps .vue consumers and emits representative sampling fact.
	chainIdx := buildBusinessChainIndex(context.Background(), root, files, index)
	var mixinJob *ai.BusinessChainJob
	for i := range chainIdx.jobs {
		if chainIdx.jobs[i].Entry.FilePath == "web/src/mixins/BillListMixin.js" {
			mixinJob = &chainIdx.jobs[i]
			break
		}
	}
	if mixinJob == nil {
		t.Fatalf("missing BillListMixin.js job in business chain index: %+v", chainIdx.jobs)
	}
	jobVueFiles := map[string]bool{}
	for _, fnID := range mixinJob.FunctionIDs {
		if s, ok := chainIdx.summaries[fnID]; ok && strings.HasSuffix(s.FilePath, ".vue") {
			jobVueFiles[s.FilePath] = true
		}
	}
	if len(jobVueFiles) > vueMixinMaxVueConsumers {
		t.Fatalf("mixin business chain job enqueued %d .vue consumers (cap %d)", len(jobVueFiles), vueMixinMaxVueConsumers)
	}
	packet := chainIdx.prepare(context.Background(), *mixinJob, 16000)
	if !strings.Contains(strings.Join(packet.RepositoryFacts, "\n"), "代表性样本上限") {
		t.Fatalf("mixin packet missing representative sampling fact: %v", packet.RepositoryFacts)
	}
}

func TestPageCapTargetedMethodSliceFallbackInResolver(t *testing.T) {
	var b strings.Builder
	b.WriteString("package com.jsh.erp.service;\npublic class DepotHeadService {\n")
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&b, "    public int handleBillStep%d(Long id) {\n", i)
		for j := 0; j < 40; j++ {
			fmt.Fprintf(&b, "        int v%d = %d;\n", j, i+j)
		}
		b.WriteString("        return 1;\n    }\n")
	}
	b.WriteString("}\n")
	const svcPath = "jshERP-boot/src/main/java/com/jsh/erp/service/DepotHeadService.java"
	root, files, index := semanticFixture(t, map[string]string{svcPath: b.String()})
	r := newRepositoryEvidenceResolver(root, files, index)

	f := ai.FindingInput{CandidateID: "chain-cap-slice", FilePath: svcPath, FunctionName: "handleBillStep20", EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
	// Simulate the file already hitting page cap.
	r.pageLedger(f, svcPath).capped = true
	req := ai.EvidenceRequest{Kind: "source", FilePath: svcPath, Symbol: "DepotHeadService#handleBillStep20", Line: 1, EndLine: 900}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{req})
	if !containsTestString(out.Missing, "lookup_page_cap:"+svcPath) {
		t.Fatalf("expected lookup_page_cap marker, got missing=%v", out.Missing)
	}
	foundMethod := false
	for _, ref := range out.References {
		if ref.FilePath == svcPath && ref.Kind == "requested_symbol" && strings.Contains(ref.Code, "handleBillStep20") {
			foundMethod = true
		}
	}
	if !foundMethod {
		t.Fatalf("expected targeted method slice for handleBillStep20 on page cap, got refs=%+v", out.References)
	}
	if v := r.lookupViolations(f, []ai.EvidenceRequest{req}, out); len(v) != 0 {
		t.Fatalf("targeted method slice fallback produced lookupViolations: %+v", v)
	}
}

func TestHallucinatedPathInventoryNotFoundVsExcludedOutsideSelection(t *testing.T) {
	const ctrlPath = "jshERP-boot/src/main/java/com/jsh/erp/controller/DepotHeadController.java"
	root, files, index := semanticFixture(t, map[string]string{
		ctrlPath: "package com.jsh.erp.controller;\npublic class DepotHeadController { public void list() {} }\n",
	})
	// Create real excluded files on disk (outside scan selection).
	excludedAppPath := "jshERP-boot/src/main/java/com/jsh/erp/controller/ExcludedController.java"
	vendorPath := "monica/vendor/laravel/jetstream/src/Http/Controllers/CurrentUserPhotoController.php"
	for rel, content := range map[string]string{
		excludedAppPath: "package com.jsh.erp.controller;\npublic class ExcludedController {}\n",
		vendorPath:      "<?php\nclass CurrentUserPhotoController {}\n",
	} {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	r := newRepositoryEvidenceResolver(root, files, index)
	anchor := ai.FindingInput{FilePath: ctrlPath, LineNumber: 2}

	// 1. Hallucinated nonexistent file (not on disk, module has .java files) -> inventory_not_found (NOT outside_scan_selection).
	hallucinated := "jshERP-boot/src/main/java/com/jsh/erp/controller/OrgaUserRelController.java"
	outHallucinated := r.resolve(context.Background(), anchor, []ai.EvidenceRequest{{Kind: "source", FilePath: hallucinated}})
	if !containsTestString(outHallucinated.Missing, "inventory_not_found:"+hallucinated) {
		t.Fatalf("hallucinated path should emit inventory_not_found, got missing=%v", outHallucinated.Missing)
	}
	if containsTestString(outHallucinated.Missing, "outside_scan_selection:"+hallucinated) {
		t.Fatalf("hallucinated path must not be conflated with outside_scan_selection: %v", outHallucinated.Missing)
	}
	if len(outHallucinated.RequestStatuses) != 1 || outHallucinated.RequestStatuses[0].DiagnosticCode != "requested_path_absent" {
		t.Fatalf("expected DiagnosticCode=requested_path_absent, got %+v", outHallucinated.RequestStatuses)
	}
	if !strings.Contains(strings.Join(outHallucinated.Feedback, "\n"), "该文件/类不在当前仓库中") {
		t.Fatalf("feedback did not tell model file/class does not exist: %v", outHallucinated.Feedback)
	}

	// 2. Real file on disk excluded from selection -> outside_scan_selection + source_not_in_scan.
	outExcluded := r.resolve(context.Background(), anchor, []ai.EvidenceRequest{{Kind: "source", FilePath: excludedAppPath}})
	if !containsTestString(outExcluded.Missing, "outside_scan_selection:"+excludedAppPath) || !containsTestString(outExcluded.Missing, "source_not_in_scan:"+excludedAppPath) {
		t.Fatalf("excluded real file should emit outside_scan_selection + source_not_in_scan, got missing=%v", outExcluded.Missing)
	}
	if len(outExcluded.RequestStatuses) != 1 || outExcluded.RequestStatuses[0].DiagnosticCode != "uploaded_path_excluded" {
		t.Fatalf("expected DiagnosticCode=uploaded_path_excluded, got %+v", outExcluded.RequestStatuses)
	}

	// 3. Vendor file on disk excluded from selection -> outside_scan_selection + source_not_in_scan.
	outVendor := r.resolve(context.Background(), anchor, []ai.EvidenceRequest{{Kind: "source", FilePath: vendorPath}})
	if !containsTestString(outVendor.Missing, "outside_scan_selection:"+vendorPath) || !containsTestString(outVendor.Missing, "source_not_in_scan:"+vendorPath) {
		t.Fatalf("excluded vendor file should emit outside_scan_selection + source_not_in_scan, got missing=%v", outVendor.Missing)
	}
}
