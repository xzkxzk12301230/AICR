package ai

import (
	"strings"
	"testing"
)

func TestThinkPHPQueryBuildersAreNotExecutedSQL(t *testing.T) {
	for _, tc := range []struct {
		code                       string
		wantExecution, wantDynamic bool
	}{
		{`return Db::raw($sql);`, false, false},
		{`return $query->raw($sql);`, false, false},
		{`return $query->whereRaw($where)->select();`, false, false},
		{`return $query->where(['id' => $id])->select();`, false, false},
		{`return Db::query($sql);`, true, true},
		{`return Db::execute('UPDATE users SET name = ? WHERE id = ?', [$name, $id]);`, true, false},
		{`return Db::query('SELECT * FROM users WHERE id = '.$id);`, true, true},
		{`return Db::query('SELECT * FROM users WHERE id = ?', [$id]);`, true, false},
		{`return Db::query($sql, [Db::raw($id)]);`, true, true},
		{`mysqli_query($conn, "SELECT * FROM records WHERE id = $id");`, true, true},
		{`mysqli_query(get_connection($settings, $name), 'SELECT count(*) FROM records');`, true, false},
		{`mysqli_execute_query($cx, 'SELECT id FROM records WHERE name = ?', [$name]);`, true, false},
		{`mysqli_prepare($cx, 'SELECT id FROM records WHERE name = ?');`, false, false},
		{`logger('mysqli_query($c, $text)');`, false, false},
		{`$adapter-> mysqli_query($c, $text);`, false, false},
		{`function &mysqli_query($conn, $sql) {}`, false, false},
		{`\mysqli_query($conn, "SELECT " . '$field' /* $note */);`, true, false},
		{`mysqli_query($conn, 'SELECT ' . "$field");`, true, true},
	} {
		t.Run(tc.code, func(t *testing.T) {
			f, d := blindSQLFixture()
			f.FilePath = "app/dao/UserDao.php"
			f.RepositoryEvidence.References = []RepositorySourceReference{{FilePath: f.FilePath, Line: 10, EndLine: 11, Code: "$id = $request->param('id');\n" + tc.code}}
			d.ChainNodes = []FindingChainNode{{Role: "source", FilePath: f.FilePath, Line: 10, Evidence: "$id = $request->param('id');"}, {Role: "sink", FilePath: f.FilePath, Line: 11, Evidence: tc.code}}
			errors := strings.Join(confirmationContractErrors(f, d), "\n")
			if strings.Contains(errors, "missing original executed SQL") == tc.wantExecution {
				t.Fatalf("wrong execution requirement: %s", errors)
			}
			if tc.wantExecution && strings.Contains(errors, "literal SQL structure") == tc.wantDynamic {
				t.Fatalf("SQL structure and separately bound arguments conflated: %s", errors)
			}
			if !tc.wantExecution && enforceConfirmationContract(f, d).VerificationStatus != "needs_review" {
				t.Fatal("query construction was accepted as confirmation")
			}
		})
	}
}
