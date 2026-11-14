package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func thinkPHPORMFixture() map[string]string {
	return map[string]string{
		"crmeb/app/dao/BaseDao.php": `<?php
namespace app\dao;
abstract class BaseDao {
 abstract protected function setModel(): string;
 public function getModel() { return $this->setModel(); }
 public function update($id, $data, $key = '') {
  $where = is_array($id) ? $id : [$key ?: $this->getPk() => $id];
  return $this->getModel()::update($data, $where);
 }
}`,
		"crmeb/app/dao/UserDao.php": `<?php
namespace app\dao;
use app\model\User;
class UserDao extends BaseDao {
 protected function setModel(): string { return User::class; }
 public function list($id) { return $this->getModel()::where('id', $id)->select(); }
}`,
		"crmeb/app/model/User.php": `<?php
namespace app\model;
use think\Model;
class User extends Model { protected $name = 'users'; }`,
		"crmeb/app/model/Unrelated.php": `<?php
namespace app\model;
use think\Model;
class Unrelated extends Model { public function update($input) { return 'UNRELATED_GUARD'; } }`,
	}
}

func TestThinkPHPORMMissingFrameworkStaysIncomplete(t *testing.T) {
	root, files, index := semanticFixture(t, thinkPHPORMFixture())
	r := newRepositoryEvidenceResolver(root, files, index)
	refs, gaps, handled := r.thinkPHPORMEvidence(context.Background(), ai.FindingInput{}, ai.EvidenceRequest{Kind: "mapper_query", FilePath: "crmeb/app/dao/UserDao.php", Symbol: "update"})
	var source strings.Builder
	for _, ref := range refs {
		source.WriteString(ref.Code)
		source.WriteByte('\n')
	}
	for _, wanted := range []string{"setModel", "return User::class", "$this->getModel()::update($data, $where)", "class User extends Model"} {
		if !strings.Contains(source.String(), wanted) {
			t.Errorf("missing actual DAO/model source %s", wanted)
		}
	}
	if !handled || !strings.Contains(strings.Join(gaps, "\n"), "think\\Model") || !strings.Contains(strings.Join(gaps, "\n"), "execution_source_missing") || !strings.Contains(strings.Join(gaps, "\n"), "binding_source_missing") {
		t.Fatalf("missing vendor source became complete: handled=%t gaps=%v", handled, gaps)
	}
	if strings.Contains(source.String(), "UNRELATED_GUARD") {
		t.Fatal("unrelated same-named method used as ORM evidence")
	}
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "mapper_query", FilePath: "crmeb/app/dao/UserDao.php", Symbol: "update"}})
	if out.Complete || len(out.RequestStatuses) != 1 || len(out.RequestStatuses[0].Missing) == 0 || len(out.References) == 0 {
		t.Fatalf("ORM missing source lost in resolver status: %+v", out)
	}
}

func TestThinkPHPORMFollowsUploadedQueryBindingSource(t *testing.T) {
	sources := thinkPHPORMFixture()
	sources["crmeb/vendor/think-orm/src/Model.php"] = `<?php
namespace think;
use think\db\Query;
class Model {
 public static function update($data, $where) { $query = new Query(); return $query->update($data, $where); }
}`
	sources["crmeb/vendor/think-orm/src/db/Query.php"] = `<?php
namespace think\db;
class Query {
 public function update($data, $where) { $conn = new Connection(); return $conn->execute($data['sql'], $where); }
}`
	sources["crmeb/vendor/think-orm/src/db/Connection.php"] = `<?php
namespace think\db;
class Connection {
 public function execute($sql, $bind) {
  $stmt = $this->pdo->prepare($sql);
  $stmt->bindValue(':id', $bind['id']);
  return $stmt->execute();
 }
}`
	root, files, index := semanticFixture(t, sources)
	r := newRepositoryEvidenceResolver(root, files, index)
	refs, gaps, handled := r.thinkPHPORMEvidence(context.Background(), ai.FindingInput{}, ai.EvidenceRequest{Kind: "persistence_mapping", FilePath: "crmeb/app/dao/UserDao.php", Symbol: "update"})
	var source strings.Builder
	for _, ref := range refs {
		source.WriteString(ref.Code)
		source.WriteByte('\n')
	}
	for _, wanted := range []string{"class User extends Model", "$query->update($data, $where)", "$conn->execute", "$this->pdo->prepare($sql)", "$stmt->bindValue", "$stmt->execute()"} {
		if !strings.Contains(source.String(), wanted) {
			t.Errorf("missing actual execution/binding source: %s", wanted)
		}
	}
	if !handled || len(gaps) != 0 {
		t.Fatalf("uploaded execution implementation was not found: %v", gaps)
	}
	// Complete describes retrieval only. Dynamic semantics remain in source
	// applicability rather than a permanent missing-source marker.
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "persistence_mapping", FilePath: "crmeb/app/dao/UserDao.php", Symbol: "update"}})
	if !out.Complete || len(out.Missing) != 0 || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "supplied" {
		t.Fatalf("supplied implementation kept a permanent retrieval gap: %+v", out)
	}
}

func TestThinkPHPORMRequiresFrameworkIdentityAndExcludesComments(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{"Other.php": `<?php
namespace other;
// use think\Model; return User::class;
class Model { function select($x) { return $x; } }
class DAO extends Model { function update($value) { return $this->select($value); } }`})
	r := newRepositoryEvidenceResolver(root, files, index)
	refs, gaps, handled := r.thinkPHPORMEvidence(context.Background(), ai.FindingInput{}, ai.EvidenceRequest{Kind: "mapper_query", FilePath: "Other.php", Symbol: "update"})
	if handled || len(refs) > 0 || len(gaps) > 0 {
		t.Fatal("generic method names or comments established ThinkPHP identity")
	}
}

func TestThinkPHPORMPreparedExecuteBindingAndIndependentGaps(t *testing.T) {
	for _, tc := range []struct {
		body                             string
		executionMissing, bindingMissing bool
	}{
		{`$stmt = $this->pdo->prepare($sql); return $stmt->execute($bind);`, false, false},
		{`$stmt = $this->pdo->prepare($sql); return $stmt->execute();`, false, true},
		{`$stmt->bindValue(':id', $id); return $stmt;`, true, false},
		{`$stmt = $this->pdo->prepare($sql); return $other->execute($sql);`, false, true},
	} {
		root, files, index := semanticFixture(t, map[string]string{"vendor/Connection.php": "<?php\nnamespace think\\db;\nclass Connection { function query($sql, $bind) { " + tc.body + " } }"})
		r := newRepositoryEvidenceResolver(root, files, index)
		_, gaps, handled := r.thinkPHPORMEvidence(context.Background(), ai.FindingInput{}, ai.EvidenceRequest{Kind: "mapper_query", FilePath: "vendor/Connection.php", Symbol: "query"})
		text := strings.Join(gaps, "\n")
		if !handled || strings.Contains(text, "execution_source_missing") != tc.executionMissing || strings.Contains(text, "binding_source_missing") != tc.bindingMissing {
			t.Fatalf("execution/binding were conflated for %s: %v", tc.body, gaps)
		}
	}
}

func TestThinkPHPORMBaseDaoUsesOnlyTypedIncomingModel(t *testing.T) {
	sources := thinkPHPORMFixture()
	sources["crmeb/app/services/UserService.php"] = `<?php
namespace app\services;
use app\dao\UserDao;
class UserService {
 private $dao;
 public function __construct(UserDao $dao) { $this->dao = $dao; }
 public function update($id, $data) { return $this->dao->update($id, $data); }
}`
	root, files, index := semanticFixture(t, sources)
	r := newRepositoryEvidenceResolver(root, files, index)
	refs, gaps, handled := r.thinkPHPORMEvidence(context.Background(), ai.FindingInput{}, ai.EvidenceRequest{Kind: "mapper_query", FilePath: "crmeb/app/dao/BaseDao.php", Symbol: "update"})
	var code strings.Builder
	for _, ref := range refs {
		code.WriteString(ref.Code)
	}
	if !handled || !strings.Contains(code.String(), "class User extends Model") || !strings.Contains(code.String(), "$this->dao->update($id, $data)") || !strings.Contains(strings.Join(gaps, "\n"), "think\\Model") {
		t.Fatalf("typed incoming DAO context was not recovered: handled=%t gaps=%v refs=%+v", handled, gaps, refs)
	}
}
