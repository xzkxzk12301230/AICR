# Monica 源码审计（2026-09-10）

## 范围与验证等级

审计对象为本地 renew/monica-main；composer.lock SHA-256：4A37FB9CD45800A33C575F9A065E1CF7D4170A7FB75A25CE94BB91DE22F088C1。
未提供 Git 提交号。审阅重点：Web/API 路由、控制器父类、BaseService 权限执行、Vault Gate/Policy、文档登记和删除、DAV 联系人导入、Markdown 和外部请求。

本轮为源码静态审计，不是运行时渗透测试。未安装依赖、未启动应用、未调用 Uploadcare 或线上接口、未修改业务代码。源码目录没有 vendor 和 tests，本轮未执行 PHP 集成测试。以下“静态确认”指代码链路和缺失校验可见，不表示已在实际部署复现。未重新核验第三方 CVE，也不声称找全所有漏洞。

## 优先结果

| 编号 | 名称 | 建议等级 | 结论 |
|---|---|---|---|
| M-01 | 只读 API Token 可进入 Vault 删除操作 | 高 | 静态确认中间件动作名不匹配；仍要求令牌所属用户具有目标 Vault 管理权限 |
| M-02 | Vault API 缺少成员关系过滤 | 中 | 静态确认可查询同账号非成员 Vault 元数据；以 Vault 私有成员隔离为安全边界 |
| M-03 | 伪造文件 UUID 可触发越权远端文件删除 | 高 | 静态确认跨信任边界；需部署启用 Uploadcare 且攻击者知道同一存储项目中的目标 UUID |
| M-04 | 文件容量配额仅前端限制且计量可伪造 | 中 | 静态确认后端缺额度及真实大小校验 |
| M-05 | 持久化下载 URL 缺少协议校验，形成危险链接/XSS 条件 | 条件性高 | 来源到 href 链路确认；脚本执行仍需隔离浏览器及部署 CSP 验证 |

## M-01：只读令牌删除 Vault（CWE-863）

证据：
- [routes/api.php:18](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/routes/api.php:18>)：auth:sanctum 下注册 apiResource('vaults')。
- [app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php:24](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php:24>)：write 能力仅应用到 store、update、delete。
- [app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php:114](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php:114>)：实际删除动作是 destroy，调用 DestroyVault。
- [app/Providers/JetstreamServiceProvider.php:50](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Providers/JetstreamServiceProvider.php:50>)：默认 API Token 能力为 read。
- [app/Domains/Vault/ManageVault/Services/DestroyVault.php:31](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Vault/ManageVault/Services/DestroyVault.php:31>)：校验的是用户 Vault 管理权限，不是令牌 write 能力。
- [app/Http/Controllers/ApiController.php:19](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Http/Controllers/ApiController.php:19>)：父类中间件处理分页，没有补充写能力校验。

影响：持有某 Vault 管理用户的只读令牌者可越过令牌权限限制，删除该用户有权管理的 Vault 及关联文件。不等于普通查看者可以删除别人的 Vault。

仅在可丢弃测试数据中验证：创建 manager 用户和测试 Vault，生成 read-only token，向该测试 Vault 的 DELETE API 发请求；预期 403 且 Vault/文件保持不变。修复后另测 write token 正常工作、viewer 即使有 write token 也不能删除。

修复：中间件动作名 delete 改 destroy；保留服务层 manager 校验；增加每个资源动作与 token scope 的矩阵测试，不能只用 Sanctum actingAs 默认全权限模拟。

## M-02：API 读取同账号非成员 Vault（CWE-862）

证据：
- [app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php:38](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php:38>)：index 使用 user()->account->vaults()。
- [app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php:75](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Vault/ManageVault/Api/Controllers/VaultController.php:75>)：show 也使用账号关系，没有用户成员约束或 Gate::authorize。
- [app/Providers/AuthServiceProvider.php:36](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Providers/AuthServiceProvider.php:36>)：vault-viewer 则要求 user->vaults() 存在 pivot 成员记录。
- [app/Policies/VaultPolicy.php:28](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Policies/VaultPolicy.php:28>)：view 委托 vault-viewer。
- [app/Http/Resources/VaultResource.php:22](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Http/Resources/VaultResource.php:22>)：返回 id、name、description、创建更新时间及 self 链接。

攻击条件：两个用户同属一个 Account，受害 Vault 不包含攻击者；攻击者有 read token。列表 API 无需猜 UUID 即可列出元数据。未发现由这个接口直接返回联系人正文，不扩大描述为跨账号泄露或整个 Vault 内容泄露。

修复：默认改为 request->user()->vaults()，show 再使用 view Policy。若产品明确要求账号管理员可读全账号，必须显式判断管理员并写入权限规范；不要把普通账号成员等同管理员。

回归：同账号成员/非成员、不同账号、管理员例外分别验证列表和单项读取。

## M-03：未验证 UUID 的文件登记 → 远端越权删除（CWE-639/CWE- confused-deputy 类问题）

证据链：
1. [app/Domains/Contact/ManageDocuments/Web/Controllers/ContactModuleDocumentController.php:22](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Web/Controllers/ContactModuleDocumentController.php:22>) 从请求接收 uuid、URL、大小。
2. [app/Domains/Contact/ManageDocuments/Services/UploadFile.php:24](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Services/UploadFile.php:24>) uuid 仅 required|string；校验本地 Vault 编辑权限及 Uploadcare 配置，但不校验远端文件归属或一次性上传凭证。
3. [app/Domains/Contact/ManageDocuments/Services/UploadFile.php:78](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Services/UploadFile.php:78>) 将 UUID 直接写入自己 Vault 的 File 记录。
4. [database/migrations/2022_02_24_002342_create_files_table.php:25](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/database/migrations/2022_02_24_002342_create_files_table.php:25>) files.uuid 没有唯一约束；远端 UUID 可被另行登记。
5. [app/Domains/Contact/ManageDocuments/Services/DestroyFile.php:59](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Services/DestroyFile.php:59>) 删除时确认的是这条本地 File 属于当前 Vault。
6. [app/Models/File.php:54](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Models/File.php:54>) 本地删除触发 FileDeleted。
7. [app/Domains/Contact/ManageDocuments/Listeners/DeleteFileInStorage.php:55](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Listeners/DeleteFileInStorage.php:55>) 监听器使用服务器 Uploadcare 密钥按 UUID 查询并删除远端文件；未关联远端对象原拥有者。
8. AppServiceProvider 注册 FileDeleted → DeleteFileInStorage（第 158 行）。

风险：攻击者可在自己的可编辑 Vault 登记一个已知目标 UUID，然后删除这条自己的本地记录，借服务器权限删除另一个 Vault/账号使用的远端对象。目标必须在同一配置凭据可访问的 Uploadcare 项目内；不是可以删除任意外部存储。UUID 可能来自曾获授权的文件链接，不能依赖 UUID 不可猜当授权。

修复：服务端确认上传完成及归属，生成绑定 account/user/vault 的一次性登记凭证；建立远端对象所有权与引用计数，删除远端前校验所有权且无其他引用。只给本地 UUID 加唯一约束不够，首次伪造登记仍可能成功。

安全验证：在假的 Uploadcare API 或专用测试项目中创建两个租户和测试文件，证明 A 的登记/删除请求不会导致对 B UUID 的远端 delete 调用。禁止使用真实业务文件测试。

## M-04：配额绕过与不可信文件大小（CWE-602/CWE-770）

证据：
- [app/Helpers/StorageHelper.php:15](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Helpers/StorageHelper.php:15>) canUploadFile 根据数据库 files.size 求和判断额度。
- [resources/js/Shared/Modules/Documents.vue:13](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/resources/js/Shared/Modules/Documents.vue:13>) 是否显示上传组件由 canUploadFile 控制。
- [app/Domains/Contact/ManageDocuments/Services/UploadFile.php:29](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Services/UploadFile.php:29>) size 只有 integer，没有非负或最大值约束。
- 同服务第 73、78、85 行：后端没有检查账号额度，直接保存客户端 size。

影响：绕过前端直接提交仍可登记文件；伪造 0/负数降低统计值。即使 UI 隐藏上传入口，后端仍不执行相同配额约束。仅证明应用侧配额可绕过，不声称已验证 Uploadcare 服务自身收费/限制行为。

修复：由服务端读取远端文件真实元数据，不信任 size/mime/url；拒绝负值；授权、上传凭证及配额在后端执行，必要时使用配额预留与并发控制。上传签名发放同样纳入账号额度管理。

回归：额度恰好用完、超额、size=-1/0、并发登记、重复 UUID、真实大小与请求声明不同。

## M-05：持久化不安全下载 URL（CWE-79，浏览器执行待验证）

[app/Domains/Contact/ManageDocuments/Web/Controllers/ContactModuleDocumentController.php:25](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Web/Controllers/ContactModuleDocumentController.php:25>)
→ [app/Domains/Contact/ManageDocuments/Services/UploadFile.php:27](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Services/UploadFile.php:27>)（仅 string）
→ [app/Domains/Contact/ManageDocuments/Web/ViewHelpers/ModuleDocumentsViewHelper.php:43](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageDocuments/Web/ViewHelpers/ModuleDocumentsViewHelper.php:43>)
→ [resources/js/Shared/Modules/Documents.vue:55](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/resources/js/Shared/Modules/Documents.vue:55>)（原生 a 标签 :href）。

具备 Vault 编辑权限的用户可以保存非 HTTPS 的任意下载 URL，另一名可查看该 Vault 的用户会看到该链接。缺少 scheme/host 限制明确存在；javascript: 等协议能否执行，还需针对部署 CSP、浏览器及实际 Vue 渲染验证。本轮没有浏览器动态 PoC，不将其标记为已动态确认 XSS。

修复：不要直接保存客户端 CDN URL；从已验证 UUID 和固定 HTTPS CDN 基址生成。后端拒绝危险协议/用户信息/非允许域，前端同样过滤协议；CSP 仅作为额外防护。

## 对上一轮自动扫描结果的校正

### CreateContact 客户端 ID 覆盖

普通 Web 新建 ContactController::store 采用字段白名单，没有 id：
[app/Domains/Contact/ManageContact/Web/Controllers/ContactController.php:75](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/ManageContact/Web/Controllers/ContactController.php:75>)。
UID 输入实际来自 DAV：
[app/Domains/Contact/Dav/Importer.php:81](<F:/Deepaudit/deepaudit-source-v3.0.4.10 - 副本 (3)/renew/monica-main/app/Domains/Contact/Dav/Importer.php:81>)，仅接受有效 UUID 且非 external；
ImportContact::getExistingContact 在 vault_id 内查询；ImportVCard 和 CardDAVBackend 写入前校验 editor。

CreateContact 先 create 再修改主键的实现不理想，冲突处理/事务仍需测试，但 contacts.id 有主键约束。不能从 id 赋值推导“覆盖其他账号联系人”。应改记为 DAV UID 冲突/原子性待验证，而不是高危跨租户覆盖已确认。建议首次 INSERT 时确定合法 UID，采用事务及显式冲突响应。

### ContactLabel 读取

routes/web.php:199 的 vault-viewer + ContactLabelController 第 24 行的 vault_id 查询条件，阻止把其他 Vault 的联系人直接读出。Label 本身未作归属限制且 find 可返回 null，仍可加固为 vault->labels()->findOrFail，但不能将联系人跨 Vault 泄露作为已证实漏洞。

### 已排除的典型误报

- PHP function execute 声明不是 SQL 调用。
- 普通 redirect()->route('固定路由') 不构成外部可控开放重定向。
- PostShowViewHelper::getSections 使用 html_input=strip 和 allow_unsafe_links=false；不能仅凭 v-html 判定日记 Markdown XSS。
- ContactPhotoController 同时按 contactId 和照片类型查询，外围已有 vault-viewer/contact-owner；不是只看到 findOrFail 就认定 IDOR。
- 地址图 URL 由 MapHelper 生成，不是直接使用用户请求 URL。
- DavClient 允许外部 URL 是潜在 SSRF/凭据转发审计点，但创建订阅的已找到入口是 Console 命令；未证明普通 Web 用户能任意设置 base_uri，暂不列为无条件 Web SSRF。

## 对 AICR 的策略建议（本轮不修改 AICR）

1. API 资源路由应展开到实际控制器动作，核对 middleware only/except 名称与 destroy 等实际方法，加入只读/写令牌矩阵。
2. 区分 Account 成员与 Vault 成员；服务权限、Gate、Policy 必须联合分析，不能仅看局部是否调用 authorize。
3. 跟踪“客户端远端对象标识 → 本地记录 → 删除事件 → 管理员存储 SDK”的跨服务副作用。
4. 将只在 UI 的配额校验与后端写入进行对照；计量字段需要来源可信性及并发验证。
5. URL 数据流必须到具体 href/src 等上下文，区分 HTML 转义与 URL 协议校验。
6. 将方法声明、授权后的安全读取、参数化 SQL 作为负例。不要把合规许可证项当代码漏洞，也不要把本报告期望答案直接塞入模型提示。

