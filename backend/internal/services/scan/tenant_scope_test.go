package scan

import (
	"context"
	"strings"
	"testing"
)

// 2026-10-14 idurar: no model had a tenant field, yet tenant_isolation stayed
// unknown in 11 of 18 unfinished chains for want of a repository-wide answer.
func TestTenantScopeFactReportsAbsentTenancy(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/backend/src/models/appModels/Invoice.js": "const invoiceSchema = new mongoose.Schema({\n  createdBy: { type: mongoose.Schema.ObjectId, ref: 'Admin' },\n  company_name: String,\n});\n",
		"app/backend/src/controllers/read.js":         "const result = await Model.findOne({ _id: req.params.id, removed: false });\n",
	})
	fact := newRepositoryEvidenceResolver(root, files, index).tenantScopeFact(context.Background())
	if !strings.Contains(fact, "未发现租户") || !strings.Contains(fact, "选定 2 个文件，已读取 2 个") || strings.Contains(fact, "不存在租户模型") {
		t.Fatalf("absent tenancy not stated: %s", fact)
	}
}

func TestTenantScopeFactListsScopingIdentifiers(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"app/models/Order.js":    "const orderSchema = new Schema({ tenantId: { type: ObjectId, required: true } });\n",
		"app/routes/orders.js":   "router.get('/', (req, res) => Order.find({ tenantId: req.user.tenantId }));\n",
		"app/models/Settings.js": "const s = new Schema({ company_name: String });\n",
	})
	fact := newRepositoryEvidenceResolver(root, files, index).tenantScopeFact(context.Background())
	if !strings.Contains(fact, "存在租户/组织作用域标识（共 2 处）") || !strings.Contains(fact, "app/models/Order.js:1（tenantId）") || strings.Contains(fact, "Settings.js") {
		t.Fatalf("tenant identifiers not listed precisely: %s", fact)
	}
}

func TestBusinessChainPacketCarriesTheTenantScopeFact(t *testing.T) {
	x, job, _ := fixtureBusinessChain(t, loadCrossFileBusinessCases(t)[0])
	packet := x.prepare(context.Background(), job, 16000)
	if len(packet.RepositoryFacts) == 0 || !strings.HasPrefix(packet.RepositoryFacts[0], "主机检索：") {
		t.Fatalf("the chain packet lacks the tenant scope fact: %v", packet.RepositoryFacts)
	}
}
