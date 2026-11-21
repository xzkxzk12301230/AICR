package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestDDLFallbackDiscoversSchemaTableAndAlterTableMigrations(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"monica/app/Models/User.php": `<?php
namespace App\Models;
class User {
    public function scopeActive($q) { return $q; }
}
`,
	})
	writeUnselected(t, root, "monica/database/migrations/2014_10_12_000000_create_users_table.php", `<?php
use Illuminate\Support\Facades\Schema;
class CreateUsersTable {
    public function up() {
        Schema::create('users', function ($table) {
            $table->id();
            $table->string('email');
        });
    }
    public function down() {
        Schema::dropIfExists('users');
    }
}
`)
	writeUnselected(t, root, "monica/database/migrations/2021_03_01_add_unique_email_to_users_table.php", `<?php
use Illuminate\Support\Facades\Schema;
class AddUniqueEmailToUsersTable {
    public function up() {
        // Schema::table('users', function ($table) { $table->string('fake_comment_col'); });
        Schema::table('users', function ($table) {
            $table->unique('email');
        });
    }
    public function down() {
        Schema::table('users', function ($table) {
            $table->dropUnique(['email']);
        });
    }
}
`)
	writeUnselected(t, root, "monica/database/migrations/2022_05_01_alter_users_uuid.sql", strings.Join([]string{
		"-- ALTER TABLE users ADD CONSTRAINT fake_comment UNIQUE (email);",
		"INSERT INTO audit_log VALUES ('ALTER TABLE users ADD CONSTRAINT fake_literal UNIQUE (email)');",
		"ALTER TABLE `users` ADD CONSTRAINT uq_users_uuid UNIQUE (`uuid`);",
	}, "\n"))

	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "monica/app/Models/User.php", LineNumber: 3}

	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "users"}})
	if !out.Complete || len(out.References) != 3 {
		t.Fatalf("expected 3 DDL statements (Schema::create + Schema::table + ALTER TABLE), got complete=%v refs=%d: %+v", out.Complete, len(out.References), out.References)
	}
	var hasCreate, hasSchemaTable, hasAlter bool
	for _, ref := range out.References {
		if strings.Contains(ref.Code, "dropUnique") || strings.Contains(ref.Code, "fake_comment") || strings.Contains(ref.Code, "fake_literal") {
			t.Fatalf("rollback down(), comment, or string literal leaked into DDL evidence: %+v", ref)
		}
		if strings.Contains(ref.Code, "Schema::create('users'") {
			hasCreate = true
		}
		if strings.Contains(ref.Code, "Schema::table('users'") && strings.Contains(ref.Code, "$table->unique('email')") {
			hasSchemaTable = true
		}
		if strings.Contains(ref.Code, "ALTER TABLE `users` ADD CONSTRAINT uq_users_uuid UNIQUE") {
			hasAlter = true
		}
	}
	if !hasCreate || !hasSchemaTable || !hasAlter {
		t.Fatalf("missing expected DDL variants create=%v schemaTable=%v alter=%v refs=%+v", hasCreate, hasSchemaTable, hasAlter, out.References)
	}

	// Verify search_schema also discovers Schema::table and ALTER TABLE via ddlFallbackEvidence.
	schemaOut := r.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "search_schema", Symbol: "users"}})
	if len(schemaOut.References) != 3 {
		t.Fatalf("search_schema expected 3 DDL refs, got %d: %+v", len(schemaOut.References), schemaOut.References)
	}

	// Verify ddlFallbackMaxRefs cap prioritizes CREATE + constraint-bearing follow-up migrations
	// when a table has many column-only migrations.
	writeUnselected(t, root, "monica/database/migrations/2020_01_01_create_orders_table.php",
		"<?php\nSchema::create('orders', function ($table) { $table->id(); });\n")
	for i := 1; i <= 5; i++ {
		writeUnselected(t, root, fmt.Sprintf("monica/database/migrations/2021_01_0%d_add_note_%d_to_orders.php", i, i),
			fmt.Sprintf("<?php\nSchema::table('orders', function ($table) { $table->string('note_%d')->nullable(); });\n", i))
	}
	writeUnselected(t, root, "monica/database/migrations/2023_01_01_add_unique_ref_to_orders.php",
		"<?php\nSchema::table('orders', function ($table) { $table->unique(['account_id', 'ref_no']); });\n")

	r2 := newRepositoryEvidenceResolver(root, files, index)
	ordersOut := r2.resolve(context.Background(), f, []ai.EvidenceRequest{{Kind: "database_constraint", Symbol: "orders"}})
	if len(ordersOut.References) != ddlFallbackMaxRefs {
		t.Fatalf("expected bounded ddlFallbackMaxRefs=%d refs, got %d: %+v", ddlFallbackMaxRefs, len(ordersOut.References), ordersOut.References)
	}
	foundOrderCreate, foundOrderUnique := false, false
	for _, ref := range ordersOut.References {
		if strings.Contains(ref.Code, "Schema::create('orders'") {
			foundOrderCreate = true
		}
		if strings.Contains(ref.Code, "$table->unique(['account_id', 'ref_no'])") {
			foundOrderUnique = true
		}
	}
	if !foundOrderCreate || !foundOrderUnique {
		t.Fatalf("bounded DDL fallback dropped CREATE or unique-constraint Schema::table: %+v", ordersOut.References)
	}
}

func TestSpringMappingLookupResolvesPluginAndMsgControllersWithZeroViolations(t *testing.T) {
	const pluginPath = "jshERP-boot/src/main/java/com/jsh/erp/controller/PluginController.java"
	const msgPath = "jshERP-boot/src/main/java/com/jsh/erp/controller/MsgController.java"
	const msgServicePath = "jshERP-boot/src/main/java/com/jsh/erp/service/MsgService.java"

	const pluginJava = `package com.jsh.erp.controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import javax.servlet.http.HttpServletRequest;

@RestController
@RequestMapping("/plugin")
public class PluginController {
    @PostMapping("/uploadInstallPluginJar")
    @ApiOperation(value = "上传并安装插件")
    public Object install(@RequestParam("file") MultipartFile file, HttpServletRequest request) {
        return pluginService.install(file);
    }
}
`
	const msgJava = `package com.jsh.erp.controller;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/msg")
public class MsgController {
    @DeleteMapping(value = "/deleteBatch")
    @ApiOperation(value = "批量删除消息")
    public Object batchDeleteMsg(@RequestParam("ids") String ids) {
        return msgService.batchDeleteMsg(ids);
    }

    @RequestMapping(path = {"/v1/export", "/exportBatch"}, method = RequestMethod.POST)
    public Object doExport(@RequestParam("ids") String ids) {
        return msgService.export(ids);
    }
}
`
	const msgServiceJava = `package com.jsh.erp.service;
public class MsgService {
    public int deleteBatch(String ids) {
        return 1;
    }
}
`
	root, files, index := semanticFixture(t, map[string]string{
		pluginPath:     pluginJava,
		msgPath:        msgJava,
		msgServicePath: msgServiceJava,
	})
	r := newRepositoryEvidenceResolver(root, files, index)

	cases := []struct {
		name           string
		req            ai.EvidenceRequest
		wantMethodName string
		wantMapping    string
	}{
		{
			name:           "PluginController bare source uploadInstallPluginJar",
			req:            ai.EvidenceRequest{Kind: "source", FilePath: pluginPath, Symbol: "uploadInstallPluginJar"},
			wantMethodName: "install(",
			wantMapping:    `@PostMapping("/uploadInstallPluginJar")`,
		},
		{
			name:           "PluginController qualified source PluginController#uploadInstallPluginJar",
			req:            ai.EvidenceRequest{Kind: "source", FilePath: pluginPath, Symbol: "PluginController#uploadInstallPluginJar"},
			wantMethodName: "install(",
			wantMapping:    `@PostMapping("/uploadInstallPluginJar")`,
		},
		{
			name:           "PluginController service_callee PluginController#uploadInstallPluginJar",
			req:            ai.EvidenceRequest{Kind: "service_callee", FilePath: pluginPath, Symbol: "PluginController#uploadInstallPluginJar"},
			wantMethodName: "install(",
			wantMapping:    `@PostMapping("/uploadInstallPluginJar")`,
		},
		{
			name:           "PluginController line=1 bare source uploadInstallPluginJar",
			req:            ai.EvidenceRequest{Kind: "source", FilePath: pluginPath, Line: 1, Symbol: "uploadInstallPluginJar"},
			wantMethodName: "install(",
			wantMapping:    `@PostMapping("/uploadInstallPluginJar")`,
		},
		{
			name:           "PluginController line=1 dot notation PluginController.uploadInstallPluginJar",
			req:            ai.EvidenceRequest{Kind: "source", FilePath: pluginPath, Line: 1, Symbol: "PluginController.uploadInstallPluginJar"},
			wantMethodName: "install(",
			wantMapping:    `@PostMapping("/uploadInstallPluginJar")`,
		},
		{
			name:           "MsgController bare source deleteBatch",
			req:            ai.EvidenceRequest{Kind: "source", FilePath: msgPath, Symbol: "deleteBatch"},
			wantMethodName: "batchDeleteMsg(",
			wantMapping:    `@DeleteMapping(value = "/deleteBatch")`,
		},
		{
			name:           "MsgController line=1 fully qualified source com.jsh.erp.controller.MsgController#deleteBatch",
			req:            ai.EvidenceRequest{Kind: "source", FilePath: msgPath, Line: 1, Symbol: "com.jsh.erp.controller.MsgController#deleteBatch"},
			wantMethodName: "batchDeleteMsg(",
			wantMapping:    `@DeleteMapping(value = "/deleteBatch")`,
		},
		{
			name:           "MsgController qualified source MsgController#deleteBatch",
			req:            ai.EvidenceRequest{Kind: "source", FilePath: msgPath, Symbol: "MsgController#deleteBatch"},
			wantMethodName: "batchDeleteMsg(",
			wantMapping:    `@DeleteMapping(value = "/deleteBatch")`,
		},
		{
			name:           "MsgController service_callee deleteBatch stays on MsgController instead of hijacking MsgService",
			req:            ai.EvidenceRequest{Kind: "service_callee", FilePath: msgPath, Symbol: "deleteBatch"},
			wantMethodName: "batchDeleteMsg(",
			wantMapping:    `@DeleteMapping(value = "/deleteBatch")`,
		},
		{
			name:           "MsgController array @RequestMapping path exportBatch",
			req:            ai.EvidenceRequest{Kind: "source", FilePath: msgPath, Symbol: "exportBatch"},
			wantMethodName: "doExport(",
			wantMapping:    `"/exportBatch"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := ai.FindingInput{FilePath: tc.req.FilePath, LineNumber: 1}
			out := r.resolve(context.Background(), f, []ai.EvidenceRequest{tc.req})
			if !out.Complete || len(out.Missing) != 0 {
				t.Fatalf("expected complete route-mapping resolution without missing gaps, got complete=%v missing=%v feedback=%v", out.Complete, out.Missing, out.Feedback)
			}
			var matched *ai.RepositorySourceReference
			for i := range out.References {
				ref := &out.References[i]
				if ref.FilePath == tc.req.FilePath && ref.Kind == "requested_symbol" &&
					strings.Contains(ref.Code, tc.wantMapping) && strings.Contains(ref.Code, tc.wantMethodName) {
					matched = ref
					break
				}
			}
			if matched == nil {
				t.Fatalf("expected requested_symbol covering %q and %q in %s, got refs=%+v", tc.wantMapping, tc.wantMethodName, tc.req.FilePath, out.References)
			}
			if !strings.Contains(strings.Join(out.Feedback, "\n"), "Spring MVC") {
				t.Fatalf("expected route-mapping feedback note, got: %v", out.Feedback)
			}
			if violations := r.lookupViolations(f, []ai.EvidenceRequest{tc.req}, out); len(violations) != 0 {
				t.Fatalf("expected 0 lookup violations, got: %+v", violations)
			}
		})
	}
}

func TestSpringMappingNegativeCommentAndPlainStringStayUnresolved(t *testing.T) {
	const ctrlPath = "jshERP-boot/src/main/java/com/jsh/erp/controller/MsgController.java"
	var b strings.Builder
	b.WriteString("package com.jsh.erp.controller;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class MsgController {\n")
	for i := 1; i <= 260; i++ {
		fmt.Fprintf(&b, "    private String pad%d = \"x\";\n", i)
	}
	b.WriteString(`
    // deleteBatch is implemented elsewhere
    // @DeleteMapping("/deleteBatch")
    @ApiOperation("deleteBatch")
    @PostMapping(value = "/other", headers = "X-Op=deleteBatch")
    public Object list() {
        logger.info("deleteBatch");
        String note = "/uploadInstallPluginJar";
        return note;
    }
}
`)
	root, files, index := semanticFixture(t, map[string]string{ctrlPath: b.String()})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: ctrlPath, LineNumber: 1}

	for _, q := range []ai.EvidenceRequest{
		{Kind: "source", FilePath: ctrlPath, Symbol: "deleteBatch"},
		{Kind: "source", FilePath: ctrlPath, Symbol: "MsgController#deleteBatch"},
		{Kind: "service_callee", FilePath: ctrlPath, Symbol: "uploadInstallPluginJar"},
	} {
		out := r.resolve(context.Background(), f, []ai.EvidenceRequest{q})
		if out.Complete {
			t.Fatalf("comment/plain-string symbol %+v must NOT resolve cleanly: %+v", q, out)
		}
		hasUnresolved := false
		for _, m := range out.Missing {
			if strings.HasPrefix(m, "local_lookup_unresolved:") {
				hasUnresolved = true
			}
		}
		if !hasUnresolved {
			t.Fatalf("expected local_lookup_unresolved for %+v, got missing=%v", q, out.Missing)
		}
		for _, ref := range out.References {
			if ref.Kind == "requested_symbol" {
				t.Fatalf("comment/plain-string symbol %+v must NOT emit requested_symbol: %+v", q, ref)
			}
		}
		if q.Kind == "source" {
			if violations := r.lookupViolations(f, []ai.EvidenceRequest{q}, out); len(violations) != 0 {
				t.Fatalf("unresolved Java comment/log-string symbol must not trigger false symbol_not_in_delivered_source: %+v", violations)
			}
		}
	}

	// Counter-check: if the Java file DOES contain a real identifier call OR a
	// real Spring mapping annotation past line 80, a truncated unresolved answer
	// MUST still be flagged by lookupViolations.
	for _, tc := range []struct {
		name  string
		extra string
	}{
		{"real Java identifier call", `    public void run() { msgService.deleteBatch("1"); }`},
		{"real Spring DeleteMapping", `    @DeleteMapping("/deleteBatch")` + "\n" + `    public void batchDelete() {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sb strings.Builder
			sb.WriteString("package com.jsh.erp.controller;\npublic class MsgController {\n")
			for i := 1; i <= 120; i++ {
				fmt.Fprintf(&sb, "    private int f%d = %d;\n", i, i)
			}
			sb.WriteString(tc.extra + "\n}\n")
			root2, files2, index2 := semanticFixture(t, map[string]string{ctrlPath: sb.String()})
			r2 := newRepositoryEvidenceResolver(root2, files2, index2)
			q := ai.EvidenceRequest{Kind: "source", FilePath: ctrlPath, Symbol: "deleteBatch"}
			broken := ai.EvidenceLookupResult{
				Missing: []string{unresolvedLookupCode(q.Kind, q.Symbol, ctrlPath)},
				References: []ai.RepositorySourceReference{{
					Kind:     "unresolved_symbol_context",
					FilePath: ctrlPath,
					Line:     1,
					EndLine:  20,
					Code:     "package com.jsh.erp.controller;\npublic class MsgController {\n",
				}},
			}
			violations := r2.lookupViolations(ai.FindingInput{FilePath: ctrlPath, LineNumber: 1}, []ai.EvidenceRequest{q}, broken)
			if len(violations) != 1 || violations[0].Kind != LookupSymbolNotDelivered {
				t.Fatalf("expected LookupSymbolNotDelivered when %s is omitted, got: %+v", tc.name, violations)
			}
		})
	}
}

func TestLookupInvariantMonicaUserDatabaseConstraintPositiveAndNegative(t *testing.T) {
	const userModelPath = "monica-main/app/Models/User.php"
	const acceptPath = "monica-main/app/Domains/Settings/ManageUsers/Services/AcceptInvitation.php"
	const migrationPath = "monica-main/database/migrations/2014_10_12_000000_create_users_table.php"

	var userPHP strings.Builder
	userPHP.WriteString("<?php\nnamespace App\\Models;\nclass User {\n")
	for i := 1; i <= 90; i++ {
		fmt.Fprintf(&userPHP, "    public function attr%d() { return %d; }\n", i, i)
	}
	userPHP.WriteString("    // relation to users table\n    public function peers() { return $this->belongsToMany(self::class, 'users'); }\n}\n")

	root, files, index := semanticFixture(t, map[string]string{
		userModelPath: userPHP.String(),
		acceptPath:    "<?php\nnamespace App\\Domains\\Settings\\ManageUsers\\Services;\nclass AcceptInvitation { public function execute() {} }\n",
	})
	writeUnselected(t, root, migrationPath, `<?php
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
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: acceptPath, LineNumber: 41}

	// Positive Case B: database_constraint on User.php alongside a partial User.php excerpt.
	dbReq := ai.EvidenceRequest{Kind: "database_constraint", Line: 1, Symbol: "users", FilePath: userModelPath}
	partialUserReq := ai.EvidenceRequest{Kind: "source", FilePath: userModelPath, Line: 1, EndLine: 25}
	out := r.resolve(context.Background(), f, []ai.EvidenceRequest{dbReq, partialUserReq})
	if violations := r.lookupViolations(f, []ai.EvidenceRequest{dbReq, partialUserReq}, out); len(violations) != 0 {
		t.Fatalf("Monica database_constraint:users with real create_users_table migration should have 0 violations, got: %+v", violations)
	}

	// Also verify Schema::table and ALTER TABLE satisfy database_constraint in lookupViolations.
	partialUserRef := ai.RepositorySourceReference{
		Kind:     "requested_source",
		FilePath: userModelPath,
		Line:     1,
		EndLine:  25,
		Code:     "<?php\nnamespace App\\Models;\nclass User {\n",
	}
	for _, ddlRef := range []ai.RepositorySourceReference{
		{Kind: "database_table_definition", FilePath: "monica-main/database/migrations/2021_alter_users.php", Line: 5, EndLine: 7, Code: "Schema::table('users', function ($table) { $table->unique('email'); });"},
		{Kind: "requested_ddl", FilePath: "monica-main/database/schema.sql", Line: 10, EndLine: 10, Code: "ALTER TABLE users ADD CONSTRAINT uq_email UNIQUE (email);"},
	} {
		res := ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{ddlRef, partialUserRef}}
		if v := r.lookupViolations(f, []ai.EvidenceRequest{dbReq}, res); len(v) != 0 {
			t.Fatalf("real DDL ref %+v should satisfy database_constraint:users without violation, got: %+v", ddlRef, v)
		}
	}

	// NEGATIVE COUNTER-EXAMPLE 2: migration/SQL mentions "users" ONLY in a comment,
	// string literal, or declares a different table (and User.php excerpt omitted "users").
	negativeRefs := []struct {
		name string
		ref  ai.RepositorySourceReference
	}{
		{
			name: "comment-only users mention in unrelated migration",
			ref: ai.RepositorySourceReference{
				Kind:     "database_table_definition",
				FilePath: "monica-main/database/migrations/2020_create_invitations.php",
				Line:     1,
				EndLine:  6,
				Code:     "// links to users table later\nSchema::create('invitations', function ($table) { $table->id(); });",
			},
		},
		{
			name: "commented-out Schema::create users",
			ref: ai.RepositorySourceReference{
				Kind:     "database_table_definition",
				FilePath: "monica-main/database/migrations/2020_old.php",
				Line:     1,
				EndLine:  4,
				Code:     "/* Schema::create('users', function ($table) { $table->id(); }); */\n// Schema::table('users', function ($table) { $table->unique('email'); });",
			},
		},
		{
			name: "SQL comment and INSERT literal only",
			ref: ai.RepositorySourceReference{
				Kind:     "requested_ddl",
				FilePath: "monica-main/database/seed.sql",
				Line:     1,
				EndLine:  3,
				Code:     "-- ALTER TABLE users ADD CONSTRAINT uq UNIQUE (email);\nINSERT INTO notes VALUES ('CREATE TABLE users (id INT)');",
			},
		},
		{
			name: "different table user_settings",
			ref: ai.RepositorySourceReference{
				Kind:     "table_constraint",
				FilePath: "monica-main/database/migrations/2020_user_settings.php",
				Line:     1,
				EndLine:  4,
				Code:     "Schema::create('user_settings', function ($table) { $table->id(); });",
			},
		},
	}
	for _, nc := range negativeRefs {
		t.Run(nc.name, func(t *testing.T) {
			res := ai.EvidenceLookupResult{References: []ai.RepositorySourceReference{nc.ref, partialUserRef}}
			violations := r.lookupViolations(f, []ai.EvidenceRequest{dbReq}, res)
			if len(violations) != 1 || violations[0].Kind != LookupSymbolNotDelivered {
				t.Fatalf("negative case %q must still fire %s, got: %+v", nc.name, LookupSymbolNotDelivered, violations)
			}
		})
	}
}

func TestLookupTransactionLockingDirectorySupport(t *testing.T) {
	const tenantCfg = "jshERP-boot/src/main/java/com/jsh/erp/config/TenantConfig.java"
	const txCfg = "jshERP-boot/src/main/java/com/jsh/erp/config/TransactionConfig.java"
	const onlyTenantCfg = "jshERP-boot/src/main/java/com/jsh/erp/only_tenant/TenantConfig.java"
	const plainCfg = "jshERP-boot/src/main/java/com/jsh/erp/plain_config/Swagger2Config.java"

	root, files, index := semanticFixture(t, map[string]string{
		tenantCfg: `package com.jsh.erp.config;
@Configuration
public class TenantConfig {
    @Bean
    public PaginationInterceptor paginationInterceptor() { return new PaginationInterceptor(); }
}
`,
		txCfg: `package com.jsh.erp.config;
@Configuration
@EnableTransactionManagement
public class TransactionConfig {
    @Bean
    public PlatformTransactionManager transactionManager() { return null; }
}
`,
		onlyTenantCfg: `package com.jsh.erp.only_tenant;
@Configuration
public class TenantConfig {
    @Bean
    public PaginationInterceptor paginationInterceptor() { return new PaginationInterceptor(); }
}
`,
		plainCfg: `package com.jsh.erp.plain_config;
@Configuration
public class Swagger2Config {
    public String title() { return "api"; }
}
`,
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	f := ai.FindingInput{FilePath: "jshERP-boot/src/main/java/com/jsh/erp/service/DepotHeadService.java", LineNumber: 1}

	for _, tc := range []struct {
		name     string
		req      ai.EvidenceRequest
		wantFile string
	}{
		{
			name:     "config dir with TransactionConfig and TenantConfig",
			req:      ai.EvidenceRequest{Kind: "transaction_locking", FilePath: "jshERP-boot/src/main/java/com/jsh/erp/config"},
			wantFile: txCfg,
		},
		{
			name:     "config dir with transaction scope label",
			req:      ai.EvidenceRequest{Kind: "transaction_locking", FilePath: "jshERP-boot/src/main/java/com/jsh/erp/config", Symbol: "transaction"},
			wantFile: txCfg,
		},
		{
			name:     "config dir with only TenantConfig securityInventory",
			req:      ai.EvidenceRequest{Kind: "transaction_locking", FilePath: "jshERP-boot/src/main/java/com/jsh/erp/only_tenant"},
			wantFile: onlyTenantCfg,
		},
		{
			name:     "config dir with plain config files only",
			req:      ai.EvidenceRequest{Kind: "transaction_locking", FilePath: "jshERP-boot/src/main/java/com/jsh/erp/plain_config"},
			wantFile: plainCfg,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := r.resolve(context.Background(), f, []ai.EvidenceRequest{tc.req})
			for _, m := range out.Missing {
				if strings.HasPrefix(m, "outside_scan_selection:") {
					t.Fatalf("directory transaction_locking lookup must not fail with outside_scan_selection: %+v", out)
				}
			}
			if !out.Complete || len(out.References) == 0 {
				t.Fatalf("expected complete directory transaction_locking evidence, got: %+v", out)
			}
			foundWanted := false
			for _, ref := range out.References {
				if ref.FilePath == tc.wantFile {
					foundWanted = true
				}
			}
			if !foundWanted {
				t.Fatalf("expected %s in references, got: %+v", tc.wantFile, out.References)
			}
			if v := r.lookupViolations(f, []ai.EvidenceRequest{tc.req}, out); len(v) != 0 {
				t.Fatalf("unexpected lookup violations: %+v", v)
			}
		})
	}

	// Nonexistent directory must still report outside_scan_selection.
	absent := r.resolve(context.Background(), f, []ai.EvidenceRequest{
		{Kind: "transaction_locking", FilePath: "jshERP-boot/src/main/java/com/jsh/erp/missing_config"},
	})
	if !strings.Contains(strings.Join(absent.Missing, ";"), "outside_scan_selection:jshERP-boot/src/main/java/com/jsh/erp/missing_config") {
		t.Fatalf("nonexistent directory should still report outside_scan_selection, got: %+v", absent.Missing)
	}
}

func TestPageCapFeedbackIncludesCompactDeclarationAndRouteOutline(t *testing.T) {
	// 1. Large Laravel routes/web.php (no indexed classes/methods)
	var webPHP strings.Builder
	webPHP.WriteString("<?php\nuse Illuminate\\Support\\Facades\\Route;\n")
	webPHP.WriteString("// Route::delete('/commented-out-route', [FakeController::class, 'destroy']);\n")
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&webPHP, "Route::middleware(['auth'])->post('/orders/action-%d', [OrderController::class, 'action%d']);\n", i, i)
		for j := 0; j < 35; j++ {
			webPHP.WriteString("// padding comment\n")
		}
	}
	const routesPath = "monica-main/routes/web.php"

	// 2. Large Java service DepotHeadService.java (indexed methods)
	var javaSvc strings.Builder
	javaSvc.WriteString("package com.jsh.erp.service;\npublic class DepotHeadService {\n")
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&javaSvc, "    @Transactional(rollbackFor = Exception.class)\n    public int handleBillStep%d(Long billId, String tenantId) {\n", i)
		for j := 0; j < 45; j++ {
			fmt.Fprintf(&javaSvc, "        int v%d = %d;\n", j, i+j)
		}
		javaSvc.WriteString("        return 1;\n    }\n")
	}
	javaSvc.WriteString("}\n")
	const servicePath = "jshERP-boot/src/main/java/com/jsh/erp/service/DepotHeadService.java"

	root, files, index := semanticFixture(t, map[string]string{
		routesPath:  webPHP.String(),
		servicePath: javaSvc.String(),
	})
	r := newRepositoryEvidenceResolver(root, files, index)

	runUntilCap := func(candidateID, file string, totalLines int) ai.EvidenceLookupResult {
		f := ai.FindingInput{CandidateID: candidateID, EvidenceRecovery: &ai.EvidenceRecoveryTrace{}}
		reqs := []ai.EvidenceRequest{{Kind: "source", FilePath: file, Line: 1, EndLine: totalLines}}
		var last ai.EvidenceLookupResult
		for round := 0; round < 12 && len(reqs) > 0; round++ {
			last = r.resolve(context.Background(), f, reqs)
			for _, ref := range last.References {
				f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
			}
			reqs = last.Continuations
		}
		return last
	}

	// Verify routes/web.php outline
	routesCap := runUntilCap("chain-routes-cap", routesPath, strings.Count(webPHP.String(), "\n")+1)
	if !strings.Contains(strings.Join(routesCap.Missing, ";"), "lookup_page_cap:"+routesPath) {
		t.Fatalf("expected lookup_page_cap for %s, got missing=%v", routesPath, routesCap.Missing)
	}
	routesFeedback := strings.Join(routesCap.Feedback, "\n")
	if !strings.Contains(routesFeedback, "line 4: Route::middleware(['auth'])->post('/orders/action-1'") {
		t.Fatalf("routes page cap feedback missing first Route:: outline entry:\n%s", routesFeedback)
	}
	if !strings.Contains(routesFeedback, "/orders/action-30") {
		t.Fatalf("routes page cap feedback missing tail Route:: outline entry:\n%s", routesFeedback)
	}
	if strings.Contains(routesFeedback, "/commented-out-route") {
		t.Fatalf("commented-out Route:: line must not appear in outline:\n%s", routesFeedback)
	}
	routeOutlineLines := 0
	for _, ln := range strings.Split(routesFeedback, "\n") {
		if strings.HasPrefix(ln, "line ") {
			routeOutlineLines++
		}
	}
	if routeOutlineLines == 0 || routeOutlineLines > pageCapOutlineMaxEntries {
		t.Fatalf("expected 1..%d route outline lines, got %d:\n%s", pageCapOutlineMaxEntries, routeOutlineLines, routesFeedback)
	}

	// Verify DepotHeadService.java outline
	svcCap := runUntilCap("chain-service-cap", servicePath, strings.Count(javaSvc.String(), "\n")+1)
	if !strings.Contains(strings.Join(svcCap.Missing, ";"), "lookup_page_cap:"+servicePath) {
		t.Fatalf("expected lookup_page_cap for %s, got missing=%v", servicePath, svcCap.Missing)
	}
	svcFeedback := strings.Join(svcCap.Feedback, "\n")
	if !strings.Contains(svcFeedback, "handleBillStep1(") || !strings.Contains(svcFeedback, "handleBillStep25(") {
		t.Fatalf("Java service page cap outline missing first/last method signatures:\n%s", svcFeedback)
	}
	svcOutlineLines := 0
	for _, ln := range strings.Split(svcFeedback, "\n") {
		if strings.HasPrefix(ln, "line ") {
			svcOutlineLines++
		}
	}
	if svcOutlineLines == 0 || svcOutlineLines > pageCapOutlineMaxEntries {
		t.Fatalf("expected 1..%d method outline lines, got %d:\n%s", pageCapOutlineMaxEntries, svcOutlineLines, svcFeedback)
	}
}
