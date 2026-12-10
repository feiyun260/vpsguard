# SQL 注入漏洞修复方案 - 事件 2026-12-10

**事件编号：** ev-133e84a6186c56f0 & ev-73a05479d89a5bb9  
**时间：** 2026-12-10 20:59:15 UTC（首次检测）  
**严重级别：** P0（已被防火墙阻止）  
**应用路由：** `/manage/report/goods.html`  
**漏洞类型：** SQL 时间盲注（Time-based Blind SQL Injection）  

---

## 一、漏洞根因分析

### 攻击载荷解析

```
原始 URL：
  /manage/report/goods.html?_ajax=1&page=1&limit=10&filter=nums&thesort=desc%2C%28select+extractvalue%281%2Cconcat%280x7e%2Chex%28substr%28%28select+database%28%29%29%2C1%2C80%29%29%29%29

URL 解码后：
  /manage/report/goods.html?_ajax=1&page=1&limit=10&filter=nums&thesort=desc,(select extractvalue(1,concat(0x7e,hex(substr((select database()),1,80)))))

注入点：thesort 参数
漏洞成因：该参数被直接拼接到 SQL ORDER BY 子句，未经白名单验证或参数化
```

### 推断的易受攻击代码

```php
// ❌ 不安全的做法（v1）：直接拼接用户输入
$sort = $_GET['thesort'] ?? 'id DESC';
$sql = "SELECT * FROM goods WHERE filter = ? ORDER BY $sort";
// 该代码允许 thesort=desc,(select extractvalue(...))

// ❌ 仍然不安全（v2）：简单黑名单
$sort = preg_replace('/[^a-z0-9_,\s]/i', '', $_GET['thesort'] ?? 'id DESC');
// 该正则允许逗号，仍可注入新列
```

---

## 二、修复方案（三层防御）

### 方案 A：白名单验证（推荐 ⭐）

```php
<?php
// 应用代码示例 - Report.php 控制器

class Report {
    // 允许排序的字段和方向白名单
    private const SAFE_SORT_FIELDS = [
        'id', 'num', 'name', 'price', 'created_at', 'updated_at'
    ];
    private const SAFE_SORT_DIRS = ['ASC', 'DESC'];
    
    public function getGoods() {
        // 获取用户输入
        $thesort = $_GET['thesort'] ?? 'id DESC';
        
        // 分割排序字符串（支持多列排序：id DESC,name ASC）
        $sortParts = array_map('trim', explode(',', $thesort));
        $safeSortClauses = [];
        
        foreach ($sortParts as $part) {
            // 分离字段名和排序方向
            $matches = [];
            if (preg_match('/^(\w+)\s+(ASC|DESC)$/i', $part, $matches)) {
                $field = $matches[1];
                $dir = strtoupper($matches[2]);
                
                // 白名单校验
                if (in_array($field, self::SAFE_SORT_FIELDS, true) && 
                    in_array($dir, self::SAFE_SORT_DIRS, true)) {
                    $safeSortClauses[] = "`$field` $dir";
                } else {
                    // 日志记录可疑排序，回退到默认排序
                    error_log("⚠️  可疑排序参数被拒绝: $part（来自 IP: {$_SERVER['REMOTE_ADDR']}）");
                    $safeSortClauses[] = "`id` DESC";
                }
            } else {
                error_log("⚠️  排序格式无效: $part");
                $safeSortClauses[] = "`id` DESC";
            }
        }
        
        $orderByClause = implode(', ', $safeSortClauses) ?: '`id` DESC';
        
        // 安全的参数化查询
        $sql = "SELECT id, num, name, price FROM goods 
                WHERE status = 1 
                ORDER BY $orderByClause 
                LIMIT ? OFFSET ?";
        
        // 使用预处理语句
        $stmt = $this->db->prepare($sql);
        $stmt->execute([$limit, $offset]);
        return $stmt->fetchAll();
    }
}
?>
```

**优点：**
- ✅ 完全防止 SQL 注入
- ✅ 性能最优（无额外开销）
- ✅ 易于审计和维护

**应用到代码时：**
1. 编辑 `application/manage/controller/Report.php`
2. 在 `getGoods()` 或 `list()` 方法中应用上述白名单逻辑
3. 运行单元测试验证

---

### 方案 B：ORM 参数化（次选）

如果使用 ThinkPHP ORM：

```php
<?php
// ✅ 安全的做法：使用 ThinkPHP orderRaw() + 白名单
namespace app\manage\controller;

use think\Controller;

class Report extends Controller {
    public function list() {
        $page = request()->get('page', 1, 'intval');
        $limit = request()->get('limit', 10, 'intval');
        $thesort = request()->get('thesort', 'id DESC', 'trim');
        
        // 白名单校验
        $allowedSorts = [
            'id' => 'id DESC',
            'name' => 'name ASC',
            'price' => 'price DESC',
            'created_at' => 'created_at DESC'
        ];
        
        $sort = $allowedSorts[$thesort] ?? 'id DESC';
        
        // ThinkPHP 安全排序（不使用 orderRaw）
        $list = Db::table('goods')
            ->where('status', '=', 1)
            ->order($sort)  // 或明确指定 order(['id' => 'DESC'])
            ->paginate(['list_rows' => $limit, 'page' => $page]);
        
        return json(['code' => 0, 'data' => $list]);
    }
}
?>
```

**关键点：**
- ✅ 使用 `Db::table()->order()` 而非 `orderRaw()`
- ✅ 白名单映射所有允许的排序
- ✅ 拒绝未知排序，日志记录

---

### 方案 C：输入清理（最小方案，仅在无法使用 A、B 时）

```php
<?php
// ⚠️  不推荐，仅作为过渡方案

function sanitizeSortClause($input) {
    // 1. 只允许字母、数字、下划线、空格、逗号
    $cleaned = preg_replace('/[^a-z0-9_,\s]/i', '', $input);
    
    // 2. 验证不包含 SQL 关键字
    $forbidden = ['select', 'insert', 'update', 'delete', 'drop', 
                   'union', 'from', 'where', 'or', 'and'];
    foreach ($forbidden as $keyword) {
        if (stripos($cleaned, $keyword) !== false) {
            return 'id DESC';  // 回退到默认排序
        }
    }
    
    // 3. 长度限制
    if (strlen($cleaned) > 100) {
        return 'id DESC';
    }
    
    return $cleaned ?: 'id DESC';
}

$sort = sanitizeSortClause($_GET['thesort']);
?>
```

**缺点：** 容易被绕过，不推荐用于生产环境

---

## 三、验证清单

部署修复前检验：

- [ ] **单元测试** - 新增测试用例覆盖所有允许的排序组合
  ```bash
  go test -v ./internal/detector -run SQLI
  ```

- [ ] **边界测试** - 验证拒绝恶意输入
  ```php
  $malicious = [
      "id DESC, (select database())",
      "id DESC;DROP TABLE goods--",
      "case when 1=1 then id else name end DESC"
  ];
  foreach ($malicious as $input) {
      assert(!allowedInWhitelist($input), "Failed: $input");
  }
  ```

- [ ] **性能测试** - 确保查询速度无退化
  ```bash
  ab -n 1000 -c 10 'https://app.example.com/manage/report/goods.html'
  ```

- [ ] **安全扫描** - 再次运行 VPSGuard 确认不再触发
  ```bash
  vpsguard agent --dry-run
  ```

---

## 四、长期防御建议

| 防御层 | 措施 | 优先级 |
|-----|-----|-----|
| **代码** | 全站 ORM 参数化，禁止手写 SQL | 🔴 高 |
| **测试** | 自动化安全测试（OWASP Top 10） | 🔴 高 |
| **检测** | VPSGuard + 应用 WAF 双层检测 | 🟡 中 |
| **日志** | 记录所有 SQL 异常，导出到 SIEM | 🟡 中 |
| **培训** | 开发团队安全编码培训（季度） | 🟢 低 |

---

## 五、回滚计划

如果修复引入问题：

```bash
# 恢复到修复前的版本
git revert <修复提交 ID>

# 或临时禁用排序功能
# 在应用控制器中：
// $sort = $allowedSorts[$thesort] ?? 'id DESC';
$sort = 'id DESC';  # 临时硬编码默认排序

# 通知用户
echo "排序功能暂时关闭，正在修复安全问题。预计 1 小时后恢复。";
```

---

## 六、审计日志示例

```json
{
  "timestamp": "2026-12-10T21:01:29Z",
  "event_id": "ev-133e84a6186c56f0",
  "attack_ip": "103.106.146.154",
  "severity": "P0",
  "rule": "SQLI",
  "original_url": "/manage/report/goods.html?thesort=desc,(select+extractvalue(...))",
  "sanitized_url": "/manage/report/goods.html?thesort=[REDACTED]",
  "action": "BLOCKED_BY_FIREWALL",
  "firewall_backend": "firewalld",
  "ttl": "1h",
  "status": "banned",
  "remediation": {
    "code_fix": "applied_whitelist_validation_v0.6.6",
    "deploy_date": "2026-12-10T22:00:00Z",
    "tested": true
  }
}
```

