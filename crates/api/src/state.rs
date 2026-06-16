use mellona_core::AccessDenyAction;
use mellona_core::RuleGroupChecker;
use mellona_core::SharedState;
use mellona_core::SingleRuleChecker;
use mellona_db::SqlitePool;
use mellona_db::dao::{
    access_rules_dao, basic_auth_rules_dao, location_acl_rules_dao, location_rules_dao,
    rate_limit_rules_dao, route_acl_rules_dao, rule_groups_dao,
};
use mellona_stream::StreamManager;
use metrics_exporter_prometheus::PrometheusHandle;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub shared: Arc<SharedState>,
    pub stream_manager: Arc<StreamManager>,
    pub prometheus_handle: PrometheusHandle,
}

impl AppState {
    pub async fn audit(&self, action: &str, target: &str, detail: &str, ip: &str) {
        // 审计日志 + 通知事件统一通过 EventBus 处理
        // IP 通过 Event.ip 字段传递，Subscriber 负责写入审计日志
        self.shared
            .event_bus
            .emit(mellona_core::Event::with_ip(action, target, detail, ip));
    }

    pub async fn rebuild_affected_rule_groups(&self, rule_type: &str, rule_id: i64) {
        let groups = match rule_groups_dao::list_groups(&self.db).await {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!("规则组列表读取失败: {}", e);
                return;
            }
        };

        for group in &groups {
            if !group.enabled {
                continue;
            }
            let gid = group.id.unwrap_or(0);
            let items = match rule_groups_dao::list_group_items(&self.db, gid).await {
                Ok(i) => i,
                Err(_) => continue,
            };

            let affected = items
                .iter()
                .any(|i| i.rule_type == rule_type && i.rule_id == rule_id);
            if !affected {
                continue;
            }

            self.rebuild_rule_group_checkers(gid).await;
        }
    }

    pub async fn rebuild_affected_domain_acl_rules(&self, rule_type: &str, rule_id: i64) {
        let all_bindings = match route_acl_rules_dao::list_all(&self.db).await {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("路由ACL规则绑定列表读取失败: {}", e);
                return;
            }
        };

        let affected_domains: Vec<String> = all_bindings
            .iter()
            .filter(|b| b.rule_type == rule_type && b.rule_id == rule_id)
            .map(|b| b.domain.clone())
            .collect();

        for domain in &affected_domains {
            self.rebuild_domain_acl_rules(domain).await;
        }
    }

    pub async fn rebuild_rule_group_checkers(&self, group_id: i64) {
        let group = match rule_groups_dao::get_group(&self.db, group_id).await {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(group_id = group_id, "规则组读取失败: {}", e);
                self.shared.rule_group_checkers.remove(&group_id);
                return;
            }
        };

        if !group.enabled {
            self.shared.rule_group_checkers.remove(&group_id);
            return;
        }

        let items = match rule_groups_dao::list_group_items(&self.db, group_id).await {
            Ok(i) => i,
            Err(e) => {
                tracing::warn!(group_id = group_id, "规则组成员读取失败: {}", e);
                self.shared.rule_group_checkers.remove(&group_id);
                return;
            }
        };

        if items.is_empty() {
            self.shared.rule_group_checkers.remove(&group_id);
            return;
        }

        let ip_item_ids: Vec<i64> = items
            .iter()
            .filter(|i| i.rule_type == "ip_access")
            .map(|i| i.rule_id)
            .collect();
        let ba_item_ids: Vec<i64> = items
            .iter()
            .filter(|i| i.rule_type == "basic_auth")
            .map(|i| i.rule_id)
            .collect();
        let rl_item_ids: Vec<i64> = items
            .iter()
            .filter(|i| i.rule_type == "rate_limit")
            .map(|i| i.rule_id)
            .collect();

        let ip_rules = if !ip_item_ids.is_empty() {
            match access_rules_dao::list_all(&self.db).await {
                Ok(all) => all
                    .into_iter()
                    .filter(|r| r.id.is_some_and(|id| ip_item_ids.contains(&id)))
                    .collect(),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let ba_rules = if !ba_item_ids.is_empty() {
            match basic_auth_rules_dao::list_all(&self.db).await {
                Ok(all) => all
                    .into_iter()
                    .filter(|r| r.id.is_some_and(|id| ba_item_ids.contains(&id)))
                    .collect(),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let rl_rules = if !rl_item_ids.is_empty() {
            match rate_limit_rules_dao::list_all(&self.db).await {
                Ok(all) => all
                    .into_iter()
                    .filter(|r| r.id.is_some_and(|id| rl_item_ids.contains(&id)))
                    .collect(),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };

        match RuleGroupChecker::new(
            &group,
            &items,
            &ip_rules,
            &ba_rules,
            &rl_rules,
            Some(self.shared.mmdb_state.clone()),
        ) {
            Ok(checker) => {
                if checker.has_any_rule() {
                    self.shared
                        .rule_group_checkers
                        .insert(group_id, Arc::new(checker));
                } else {
                    self.shared.rule_group_checkers.remove(&group_id);
                }
            }
            Err(e) => {
                tracing::warn!(group_id = group_id, "RuleGroupChecker 构建失败: {}", e);
                self.shared.rule_group_checkers.remove(&group_id);
            }
        }
    }

    pub async fn rebuild_rule_group_checker_for_domain(&self, domain: &str) {
        let bindings = match rule_groups_dao::list_route_groups(&self.db, domain).await {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(domain = domain, "路由规则组绑定读取失败: {}", e);
                self.shared.domain_rule_groups.remove(domain);
                return;
            }
        };

        if bindings.is_empty() {
            self.shared.domain_rule_groups.remove(domain);
            return;
        }

        let group_ids: Vec<i64> = bindings.iter().map(|b| b.group_id).collect();

        for gid in &group_ids {
            self.rebuild_rule_group_checkers(*gid).await;
        }

        self.shared
            .domain_rule_groups
            .insert(domain.to_string(), group_ids);
    }

    pub async fn rebuild_domain_acl_rules(&self, domain: &str) {
        let bindings = match route_acl_rules_dao::list_by_domain(&self.db, domain).await {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(domain = domain, "路由ACL规则绑定读取失败: {}", e);
                self.shared.domain_acl_rules.remove(domain);
                return;
            }
        };

        if bindings.is_empty() {
            self.shared.domain_acl_rules.remove(domain);
            return;
        }

        let ip_rules = access_rules_dao::list_all(&self.db)
            .await
            .unwrap_or_default();
        let ba_rules = basic_auth_rules_dao::list_all(&self.db)
            .await
            .unwrap_or_default();
        let rl_rules = rate_limit_rules_dao::list_all(&self.db)
            .await
            .unwrap_or_default();

        let mut checkers: Vec<Arc<SingleRuleChecker>> = Vec::new();

        for binding in &bindings {
            let deny_action = AccessDenyAction::parse_name(&binding.deny_action);

            match binding.rule_type.as_str() {
                "ip_access" => {
                    if let Some(rule) = ip_rules.iter().find(|r| r.id == Some(binding.rule_id))
                        && rule.enabled
                    {
                        if rule.source == "geoip" {
                            let checker = SingleRuleChecker::from_geoip_rule(
                                rule,
                                deny_action,
                                self.shared.mmdb_state.clone(),
                            );
                            checkers.push(Arc::new(checker));
                        } else if let Ok(checker) =
                            SingleRuleChecker::from_ip_rule(rule, deny_action)
                        {
                            checkers.push(Arc::new(checker));
                        }
                    }
                }
                "basic_auth" => {
                    if let Some(rule) = ba_rules.iter().find(|r| r.id == Some(binding.rule_id))
                        && rule.enabled
                    {
                        let checker = SingleRuleChecker::from_basic_auth_rule(rule, deny_action);
                        checkers.push(Arc::new(checker));
                    }
                }
                "rate_limit" => {
                    if let Some(rule) = rl_rules.iter().find(|r| r.id == Some(binding.rule_id))
                        && rule.enabled
                    {
                        let checker = SingleRuleChecker::from_rate_limit_rule(rule, deny_action);
                        checkers.push(Arc::new(checker));
                    }
                }
                _ => {}
            }
        }

        if checkers.is_empty() {
            self.shared.domain_acl_rules.remove(domain);
        } else {
            self.shared
                .domain_acl_rules
                .insert(domain.to_string(), checkers);
        }
    }

    /// 重新加载指定域名的 Location 规则到内存（含 ACL 覆盖）
    pub async fn reload_location_rules(&self, domain: &str) {
        let locations = match location_rules_dao::list_by_domain(&self.db, domain).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(domain = domain, "Location 规则加载失败: {}", e);
                return;
            }
        };

        // 批量加载所有 location 的 ACL 覆盖
        let location_ids: Vec<i64> = locations.iter().map(|l| l.id).collect();
        let acl_map = match location_acl_rules_dao::list_by_locations(&self.db, &location_ids).await
        {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(
                    domain = domain,
                    "Location ACL 规则加载失败，跳过 ACL 覆盖: {}",
                    e
                );
                return;
            }
        };

        // 批量加载所有 location 的规则组绑定
        let group_map = location_acl_rules_dao::list_location_groups_batch(&self.db, &location_ids)
            .await
            .unwrap_or_default();

        // 加载所有 ACL 规则（用于构建 checker）
        let ip_rules = match access_rules_dao::list_all(&self.db).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(domain = domain, "IP 访问规则加载失败，跳过 ACL 覆盖: {}", e);
                return;
            }
        };
        let ba_rules = match basic_auth_rules_dao::list_all(&self.db).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(
                    domain = domain,
                    "Basic Auth 规则加载失败，跳过 ACL 覆盖: {}",
                    e
                );
                return;
            }
        };
        let rl_rules = match rate_limit_rules_dao::list_all(&self.db).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(domain = domain, "限流规则加载失败，跳过 ACL 覆盖: {}", e);
                return;
            }
        };

        // 填充 acl_overrides，并构建 location 级 ACL checker
        // 先收集该 domain 下旧的 location id（用于清理已删除 location 的孤立 checker）
        let old_location_ids: std::collections::HashSet<i64> = self
            .shared
            .routes
            .get(domain)
            .map(|r| r.locations.iter().map(|l| l.id).collect())
            .unwrap_or_default();
        let new_location_ids: std::collections::HashSet<i64> =
            locations.iter().map(|l| l.id).collect();

        let locations: Vec<_> = locations
            .into_iter()
            .map(|mut loc| {
                if let Some(acl_rules) = acl_map.get(&loc.id) {
                    if !acl_rules.is_empty() {
                        loc.acl_overrides = Some(acl_rules.clone());

                        // 构建 SingleRuleChecker 列表
                        let mut checkers: Vec<Arc<SingleRuleChecker>> = Vec::new();
                        for binding in acl_rules {
                            let deny_action = AccessDenyAction::parse_name(&binding.deny_action);
                            match binding.rule_type.as_str() {
                                "ip_access" => {
                                    if let Some(rule) =
                                        ip_rules.iter().find(|r| r.id == Some(binding.rule_id))
                                        && rule.enabled
                                    {
                                        if rule.source == "geoip" {
                                            let checker = SingleRuleChecker::from_geoip_rule(
                                                rule,
                                                deny_action,
                                                self.shared.mmdb_state.clone(),
                                            );
                                            checkers.push(Arc::new(checker));
                                        } else if let Ok(checker) =
                                            SingleRuleChecker::from_ip_rule(rule, deny_action)
                                        {
                                            checkers.push(Arc::new(checker));
                                        }
                                    }
                                }
                                "basic_auth" => {
                                    if let Some(rule) =
                                        ba_rules.iter().find(|r| r.id == Some(binding.rule_id))
                                        && rule.enabled
                                    {
                                        let checker = SingleRuleChecker::from_basic_auth_rule(
                                            rule,
                                            deny_action,
                                        );
                                        checkers.push(Arc::new(checker));
                                    }
                                }
                                "rate_limit" => {
                                    if let Some(rule) =
                                        rl_rules.iter().find(|r| r.id == Some(binding.rule_id))
                                        && rule.enabled
                                    {
                                        let checker = SingleRuleChecker::from_rate_limit_rule(
                                            rule,
                                            deny_action,
                                        );
                                        checkers.push(Arc::new(checker));
                                    }
                                }
                                _ => {}
                            }
                        }

                        if checkers.is_empty() {
                            self.shared.location_acl_checkers.remove(&loc.id);
                        } else {
                            self.shared.location_acl_checkers.insert(loc.id, checkers);
                        }
                    } else {
                        self.shared.location_acl_checkers.remove(&loc.id);
                    }
                } else {
                    self.shared.location_acl_checkers.remove(&loc.id);
                }

                // 填充 group_overrides
                if let Some(group_ids) = group_map.get(&loc.id) {
                    if !group_ids.is_empty() {
                        loc.group_overrides = Some(group_ids.clone());
                    }
                }

                loc
            })
            .collect();

        // 清理已删除 location 的孤立 checker（只清理该 domain 下的）
        for old_id in &old_location_ids {
            if !new_location_ids.contains(old_id) {
                self.shared.location_acl_checkers.remove(old_id);
            }
        }

        // 同步 Location 级缓存策略到 cache_policies 表
        // 先清理该 domain 下旧的路径级缓存策略
        self.shared
            .cache_policies
            .retain(|k, _| !k.starts_with(&format!("{}|/", domain)));

        // 写入有缓存覆盖的 Location 策略
        for loc in &locations {
            if loc.cache_enabled.is_some() || loc.cache_ttl_seconds.is_some() {
                let policy_key = mellona_core::cache::make_policy_key(domain, &loc.path_pattern);
                let sni_config = self
                    .shared
                    .cache_policies
                    .get(&mellona_core::cache::make_policy_key(domain, ""))
                    .map(|c| c.value().clone());
                let (enabled, ttl, path_prefixes) = match &sni_config {
                    Some(sni) => (
                        loc.cache_enabled.unwrap_or(sni.enabled),
                        loc.cache_ttl_seconds.unwrap_or(sni.ttl_seconds),
                        sni.path_prefixes.clone(),
                    ),
                    None => {
                        // SNI 级策略未加载：如果设了 TTL 说明想开缓存，否则默认关闭
                        let default_enabled =
                            loc.cache_enabled.unwrap_or(loc.cache_ttl_seconds.is_some());
                        (
                            default_enabled,
                            loc.cache_ttl_seconds.unwrap_or(86400),
                            vec![],
                        )
                    }
                };
                self.shared.cache_policies.insert(
                    policy_key,
                    mellona_core::cache::CacheConfig {
                        enabled,
                        ttl_seconds: ttl,
                        path_prefixes,
                        route_path_prefix: loc.path_pattern.clone(),
                    },
                );
            }
        }

        // 重建该 domain 的路径级缓存索引
        mellona_core::cache::rebuild_path_index(
            &self.shared.cache_policies,
            &self.shared.cache_path_index,
            domain,
        );

        if let Some(mut route) = self.shared.routes.get_mut(domain) {
            route.locations = locations;
        }
    }
}
