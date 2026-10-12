package scan

import (
	"fmt"
	"strings"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

// curatedBenchmarkCase is intentionally cluster based. Source locations are
// anchors for evidence review, while matching is driven by taxonomy, entry and
// sensitive-effect anchors so harmless line movement does not erase recall.
type curatedBenchmarkCase struct {
	ClusterID      string
	Taxonomy       string
	Title          string
	FilePath       string
	Severity       string
	EntryAnchor    string
	EffectAnchor   string
	SourceRevision string
	Expectation    string
}

var curatedProjectBenchmarks = map[string][]curatedBenchmarkCase{
	"macrozheng/mall":       mallFamilyBenchmarks("MALL", "0504e86b1f1b6f1b8aa6a734d37a90fb67346be7"),
	"macrozheng/mall-swarm": mallFamilyBenchmarks("MSWARM", "04c442fe318356bae4445a109dde7af297ce1e84"),
	"gz-yami/mall4j": {
		{"MALL4J-001", "account_recovery", "公开接口可直接重置任意用户名密码", "UserRegisterController.java", "critical", "updatePwd|/user/updatePwd", "setPassword|updateById", "d313c7f836233fe945014a8cd0cf3f1809c7f740", "report"},
		{"MALL4J-002", "payment_workflow", "支付接口绕过真实支付并直接置为成功", "PayController.java", "critical", "pay|payment", "paySuccess", "d313c7f836233fe945014a8cd0cf3f1809c7f740", "report"},
		{"MALL4J-003", "object_authorization", "匿名删除任意商品评论", "ProdCommController.java", "high", "remove|delete|prodComm", "removeById", "d313c7f836233fe945014a8cd0cf3f1809c7f740", "report"},
		{"MALL4J-004", "unrestricted_upload", "文件上传缺少内容和大小限制", "FileController.java", "medium", "upload|file", "uploadFile|putObject", "d313c7f836233fe945014a8cd0cf3f1809c7f740", "report"},
		{"MALL4J-NEG-001", "dependency_reachability", "XXL-JOB 示例处理器 SSRF 当前不可达", "pom.xml", "high", "xxl-job-core", "SampleXxlJob.httpJobHandler", "d313c7f836233fe945014a8cd0cf3f1809c7f740", "not_report"},
		{"MALL4J-NEG-002", "dependency_reachability", "jsoup 内置 Safelist 不满足公告利用条件", "pom.xml", "medium", "jsoup", "Safelist.relaxed", "d313c7f836233fe945014a8cd0cf3f1809c7f740", "not_report"},
	},
	"gz-yami/mall4cloud": {
		{"MALL4CLOUD-001", "payment_workflow", "支付请求直接触发成功回调且可跨用户支付", "PayController.java", "critical", "pay|payInfo", "notify|paySuccess|PayNoticeController", "6d2ec2718b5cabbbae5e32ea05604112687b0a69", "report"},
		{"MALL4CLOUD-002", "object_authorization", "订单支付信息越权读取", "OrderController.java", "high", "order_pay_info|getOrderPayInfo", "orderIds|consignee|mobile", "6d2ec2718b5cabbbae5e32ea05604112687b0a69", "report"},
		{"MALL4CLOUD-003", "function_authorization", "普通 App 侧暴露库存锁管理接口", "SkuStockLockController.java", "high", "sku_stock_lock|save|update|delete", "save|update|removeById", "6d2ec2718b5cabbbae5e32ea05604112687b0a69", "report"},
		{"MALL4CLOUD-004", "unrestricted_upload", "对象存储上传缺少类型大小和内容校验", "OssController.java", "medium", "upload|credential|policy", "putObject|MinioTemplate", "6d2ec2718b5cabbbae5e32ea05604112687b0a69", "report"},
	},
	"eastworld/wechat-app-mall": {
		{"WECHAT-NEG-001", "example_secret", "注释中的 UUID 示例令牌不是有效凭据", "packageFx/pages/index/index.js", "high", "uuid|token", "comment|example", "c110f292e3c90fb548b3677d6f0d2e21002bc6c0", "not_report"},
		{"WECHAT-NEG-002", "public_identifier", "公开小程序 AppID 不是秘密", "project.config.json", "medium", "appid", "public identifier", "c110f292e3c90fb548b3677d6f0d2e21002bc6c0", "not_report"},
	},
}

func mallFamilyBenchmarks(prefix, revision string) []curatedBenchmarkCase {
	return []curatedBenchmarkCase{
		{prefix + "-001", "payment_workflow", "任意订单可被直接标记为支付成功", "OmsPortalOrderController.java", "critical", "paySuccess|/order/paySuccess", "paySuccess|updateByPrimaryKeySelective", revision, "report"},
		{prefix + "-002", "object_authorization", "订单详情越权读取", "OmsPortalOrderServiceImpl.java", "high", "detail|orderId", "selectByPrimaryKey|selectList", revision, "report"},
		{prefix + "-003", "object_authorization", "任意取消他人未支付订单", "OmsPortalOrderServiceImpl.java", "high", "cancelUserOrder|cancelOrder", "release|updateByPrimaryKeySelective", revision, "report"},
		{prefix + "-004", "price_tampering", "支付宝金额由客户端决定且回调校验不完整", "AlipayServiceImpl.java", "critical", "pay|notify", "totalAmount|total_amount|trade_status", revision, "report"},
		{prefix + "-005", "account_recovery", "验证码泄露导致任意账号密码重置", "UmsMemberController.java", "critical", "getAuthCode|updatePassword", "authCode|setPassword", revision, "report"},
		{prefix + "-006", "unrestricted_upload", "匿名任意文件上传并公开读取", "MinioController.java", "high", "upload|/minio/upload", "putObject|setBucketPolicy", revision, "report"},
		{prefix + "-NEG-001", "generated_sql", "MyBatis 生成 SQL 缺少外部输入传播链", "Mapper.xml", "high", "GeneratedCriteria|foreach", "select|update", revision, "not_report"},
	}
}

// EnsureCuratedProjectBenchmarks imports the versioned acceptance catalog for
// recognized public repositories. It is idempotent and never overwrites cases
// users edited or disabled.
func EnsureCuratedProjectBenchmarks(db *gorm.DB, project *models.Project) (int, error) {
	if db == nil || project == nil || strings.TrimSpace(project.ID) == "" {
		return 0, nil
	}
	repositoryKey := curatedBenchmarkRepositoryKey(project.RepoURL)
	if repositoryKey == "" {
		var repositories []models.ProjectRepository
		if err := db.Where("project_id = ? AND is_active = ?", project.ID, true).Find(&repositories).Error; err != nil {
			return 0, err
		}
		for _, repository := range repositories {
			key := curatedBenchmarkRepositoryKey(repository.RepoURL)
			if len(curatedProjectBenchmarks[key])+len(reviewedSourceBenchmarks[key]) > 0 {
				repositoryKey = key
				break
			}
		}
	}
	if repositoryKey == "" {
		// ZIP/local imports commonly preserve only the repository folder name.
		// Keep this fallback deliberately exact so unrelated projects are not
		// silently enrolled in the public OSS acceptance catalog.
		aliases := map[string]string{
			"mall": "macrozheng/mall", "mall-swarm": "macrozheng/mall-swarm",
			"mall4j": "gz-yami/mall4j", "mall4cloud": "gz-yami/mall4cloud",
			"wechat-app-mall": "eastworld/wechat-app-mall",
			"javasecurity":    "local/javasecurity-main", "javasecurity-main": "local/javasecurity-main",
			"monica": "local/monica-main", "monica-main": "local/monica-main",
		}
		repositoryKey = aliases[strings.ToLower(strings.TrimSpace(project.Name))]
	}
	catalog := append([]curatedBenchmarkCase(nil), curatedProjectBenchmarks[repositoryKey]...)
	snapshotCases := map[string]benchmarkSourceExcerpt{}
	for _, item := range reviewedSourceBenchmarks[repositoryKey] {
		item.Case.SourceRevision = benchmarkExcerptRevision(item)
		catalog = append(catalog, item.Case)
		snapshotCases[item.Case.ClusterID] = item
	}
	created := 0
	for _, source := range catalog {
		var count int64
		if err := db.Model(&models.BenchmarkCase{}).
			Where("project_id = ? AND cluster_id = ?", project.ID, source.ClusterID).
			Count(&count).Error; err != nil {
			return created, err
		}
		if count > 0 {
			continue
		}
		catalogID, scanner, notes := "oss-mall-20260812", "", "AICR 公开商城项目人工审计基线"
		if snapshot, ok := snapshotCases[source.ClusterID]; ok {
			catalogID, scanner, notes = "local-source-excerpts-20260907-v1", snapshot.Scanner, snapshot.Notes
		}
		scope := ""
		if _, ok := snapshotCases[source.ClusterID]; ok {
			scope = "source_function"
			if scanner == "sink_discovery" {
				scope = "direct_sink"
			}
		}
		expected := fmt.Sprintf(`{"expectation":%q,"catalog":%q,"evaluation_only":true,"scanner":%q,"evidence_scope":%q}`, source.Expectation, catalogID, scanner, scope)
		item := models.BenchmarkCase{
			ProjectID: project.ID, ClusterID: source.ClusterID, Taxonomy: source.Taxonomy,
			EntryAnchor: source.EntryAnchor, EffectAnchor: source.EffectAnchor, SourceRevision: source.SourceRevision,
			Title: source.Title, Description: notes, FilePath: source.FilePath,
			Severity: source.Severity, Category: source.Taxonomy, Expected: expected, IsActive: true,
		}
		if err := db.Create(&item).Error; err != nil {
			return created, err
		}
		created++
	}
	return created, nil
}

func curatedBenchmarkRepositoryKey(value string) string {
	key := normalizedRepositoryKey(value)
	switch key {
	case "dominikschadow/javasecurity":
		return "local/javasecurity-main"
	case "monicahq/monica":
		return "local/monica-main"
	default:
		return key
	}
}

func normalizedRepositoryKey(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimSuffix(value, "/")
	value = strings.TrimSuffix(value, ".git")
	value = strings.TrimPrefix(value, "git@github.com:")
	value = strings.TrimPrefix(value, "ssh://git@github.com/")
	value = strings.TrimPrefix(value, "https://github.com/")
	value = strings.TrimPrefix(value, "http://github.com/")
	if strings.Count(value, "/") != 1 {
		return ""
	}
	return value
}
