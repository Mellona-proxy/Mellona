use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// 解析 upstream 字符串为多个目标地址
/// 支持逗号分隔：`http://10.0.0.1:8080,http://10.0.0.2:8080`
pub fn parse_upstreams(upstream: &str) -> Vec<String> {
    upstream
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// 解析权重字符串，如 "3,1,2"
/// 返回与 targets 等长的权重向量，解析失败或数量不匹配时全部为 1
pub fn parse_weights(weights_str: &str, target_count: usize) -> Vec<u32> {
    if weights_str.is_empty() || target_count == 0 {
        return vec![1; target_count];
    }
    let parsed: Vec<u32> = weights_str
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .filter(|w| *w > 0)
        .collect();

    if parsed.len() != target_count {
        return vec![1; target_count];
    }
    parsed
}

// ── Gradual Weight ──────────────────────────────────────────────────

/// 渐进权重：从 start_weight 线性增长到 end_weight
/// 供慢启动和金丝雀共用
pub struct GradualWeight {
    /// 起始权重（0.0~1.0）
    start_weight: f64,
    /// 目标权重（0.0~1.0）
    end_weight: f64,
    /// 渐进持续时间（秒）
    duration_secs: u64,
    /// 开始时间（epoch 秒）
    started_at: AtomicU64,
}

impl GradualWeight {
    pub fn new(start_weight: f64, end_weight: f64, duration_secs: u64) -> Self {
        Self {
            start_weight,
            end_weight,
            duration_secs: duration_secs.max(1),
            started_at: AtomicU64::new(current_epoch_secs()),
        }
    }

    /// 重置开始时间
    pub fn reset(&self) {
        self.started_at
            .store(current_epoch_secs(), Ordering::Relaxed);
    }

    /// 计算当前权重
    /// - 未开始或 duration 为 0：返回 start_weight
    /// - 已完成：返回 end_weight
    /// - 进行中：线性插值
    pub fn current_weight(&self) -> f64 {
        let started_at = self.started_at.load(Ordering::Relaxed);
        let now = current_epoch_secs();
        let elapsed = now.saturating_sub(started_at);

        if elapsed >= self.duration_secs {
            self.end_weight
        } else {
            let progress = elapsed as f64 / self.duration_secs as f64;
            self.start_weight + (self.end_weight - self.start_weight) * progress
        }
    }

    /// 是否已完成渐进
    pub fn is_complete(&self) -> bool {
        let started_at = self.started_at.load(Ordering::Relaxed);
        current_epoch_secs().saturating_sub(started_at) >= self.duration_secs
    }

    /// 设置开始时间（用于恢复场景）
    pub fn set_started_at(&self, t: u64) {
        self.started_at.store(t, Ordering::Relaxed);
    }

    /// 获取开始时间
    pub fn started_at(&self) -> u64 {
        self.started_at.load(Ordering::Relaxed)
    }
}

// ── Circuit Breaker ──────────────────────────────────────────────────

/// 熔断器内部状态常量
const CB_CLOSED: u8 = 0;
const CB_OPEN: u8 = 1;
const CB_SLOW_START: u8 = 2;

/// 滑动窗口的时间桶
#[derive(Default)]
struct WindowBucket {
    successes: u32,
    failures: u32,
}

/// 滑动窗口数据（时间分桶环形缓冲区）
struct SlidingWindowData {
    /// 环形缓冲区
    buckets: Vec<WindowBucket>,
    /// 每个桶的时长（秒）
    bucket_duration_secs: u64,
    /// 当前桶在环形缓冲区中的索引
    current_idx: usize,
    /// 当前桶对应的起始时间（秒级时间戳）
    current_start_secs: u64,
}

impl SlidingWindowData {
    fn new(window_secs: u32) -> Self {
        // 将窗口分为 10 个桶，每个桶覆盖 window_secs/10 秒
        let bucket_count = 10usize;
        let bucket_duration_secs = (window_secs as u64).max(1) / bucket_count as u64;
        let bucket_duration_secs = bucket_duration_secs.max(1); // 至少 1 秒
        let now_secs = current_epoch_secs();
        Self {
            buckets: (0..bucket_count).map(|_| WindowBucket::default()).collect(),
            bucket_duration_secs,
            current_idx: 0,
            current_start_secs: now_secs,
        }
    }

    /// 推进到当前时间，清除过期桶
    fn advance_to(&mut self, now_secs: u64) {
        let elapsed = now_secs.saturating_sub(self.current_start_secs);
        let buckets_to_advance = (elapsed / self.bucket_duration_secs) as usize;
        if buckets_to_advance == 0 {
            return;
        }
        // 最多推进整个环形缓冲区长度（防止时间跳跃导致全部清空后越界）
        let advance = buckets_to_advance.min(self.buckets.len());
        for i in 1..=advance {
            let idx = (self.current_idx + i) % self.buckets.len();
            self.buckets[idx] = WindowBucket::default();
        }
        self.current_idx = (self.current_idx + advance) % self.buckets.len();
        self.current_start_secs += (advance as u64) * self.bucket_duration_secs;
    }

    /// 记录一次请求结果
    fn record(&mut self, success: bool) {
        let now_secs = current_epoch_secs();
        self.advance_to(now_secs);
        if success {
            self.buckets[self.current_idx].successes += 1;
        } else {
            self.buckets[self.current_idx].failures += 1;
        }
    }

    /// 计算窗口内的 (总请求数, 成功率 0.0~1.0)
    fn success_rate(&self) -> (u32, f64) {
        let mut total_successes = 0u32;
        let mut total_failures = 0u32;
        for bucket in &self.buckets {
            total_successes += bucket.successes;
            total_failures += bucket.failures;
        }
        let total = total_successes + total_failures;
        let rate = if total == 0 {
            1.0 // 无请求时视为健康
        } else {
            total_successes as f64 / total as f64
        };
        (total, rate)
    }
}

/// 获取当前 Unix 时间戳（秒）
fn current_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 单个后端目标的熔断器（滑动窗口 + 慢启动）
///
/// 三种状态：
/// - **Closed**：正常放行，滑动窗口监控成功率
/// - **Open**：熔断，拒绝流量；等待 recovery_timeout 后进入 SlowStart
/// - **SlowStart**：渐进恢复，逐步增加流量比例；失败率超阈值才回退到 Open
///
/// SlowStart（半开）状态的失败判断采用与 Resilience4j 一致的最佳实践：
/// 维护独立的探测计数器，当探测请求数达到 `slow_start_min_probes` 后，
/// 如果失败率超过 `slow_start_failure_percent` 则回退到 Open，
/// 而非单次失败即回退（避免网络抖动导致反复震荡）。
pub struct CircuitBreaker {
    /// 状态：CB_CLOSED / CB_OPEN / CB_SLOW_START
    state: AtomicU8,
    /// 进入 Open 状态的时间（epoch 秒）
    opened_at: AtomicU64,
    /// 慢启动渐进权重（复用 GradualWeight）
    slow_start_weight: GradualWeight,
    /// 滑动窗口
    window: parking_lot::Mutex<SlidingWindowData>,
    /// 滑动窗口大小（秒）
    window_secs: u32,
    /// 失败率阈值（0-100），窗口内失败率超过此值触发熔断
    failure_percent: u32,
    /// 窗口内最少请求数，低于此数不评估成功率
    min_requests: u32,
    /// Open 状态持续时间（秒），之后进入 SlowStart
    recovery_timeout_secs: u64,
    /// SlowStart 持续时间（秒），期间流量从 slow_start_start_percent 线性增长到 100%
    slow_start_secs: u64,
    /// SlowStart 起始流量比例已内置到 slow_start_weight 中，此字段仅保留用于调试
    #[allow(dead_code)]
    slow_start_start_percent: f64,
    /// SlowStart 失败率阈值（0-100），探测请求失败率超此值才回退 Open（默认 50）
    slow_start_failure_percent: u32,
    /// SlowStart 最少探测请求数，低于此数不评估失败率（默认 3）
    slow_start_min_probes: u32,
    /// SlowStart 探测计数器（成功数、失败数）
    half_open_counter: parking_lot::Mutex<(u32, u32)>,
}

impl CircuitBreaker {
    pub fn new(
        window_secs: u32,
        failure_percent: u32,
        min_requests: u32,
        recovery_timeout_secs: u64,
        slow_start_secs: u64,
    ) -> Self {
        Self::with_slow_start_config(
            window_secs,
            failure_percent,
            min_requests,
            recovery_timeout_secs,
            slow_start_secs,
            0.1, // 10% 起始比例
            50,  // 50% 失败率阈值
            3,   // 最少 3 次探测
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_slow_start_config(
        window_secs: u32,
        failure_percent: u32,
        min_requests: u32,
        recovery_timeout_secs: u64,
        slow_start_secs: u64,
        slow_start_start_percent: f64,
        slow_start_failure_percent: u32,
        slow_start_min_probes: u32,
    ) -> Self {
        let start_pct = slow_start_start_percent.clamp(0.01, 1.0);
        Self {
            state: AtomicU8::new(CB_CLOSED),
            opened_at: AtomicU64::new(0),
            slow_start_weight: GradualWeight::new(start_pct, 1.0, slow_start_secs),
            window: parking_lot::Mutex::new(SlidingWindowData::new(window_secs)),
            window_secs,
            failure_percent,
            min_requests,
            recovery_timeout_secs,
            slow_start_secs,
            slow_start_start_percent: start_pct,
            slow_start_failure_percent,
            slow_start_min_probes: slow_start_min_probes.max(1),
            half_open_counter: parking_lot::Mutex::new((0, 0)),
        }
    }

    /// 检查是否可用，返回 (是否可用, 流量权重 0.0~1.0, 状态变化)
    pub fn is_available(&self) -> (bool, f64, Option<(&'static str, &'static str)>) {
        let state = self.state.load(Ordering::Relaxed);
        match state {
            CB_CLOSED => (true, 1.0, None),
            CB_OPEN => {
                let opened_at = self.opened_at.load(Ordering::Relaxed);
                let now = current_epoch_secs();
                if now >= opened_at + self.recovery_timeout_secs {
                    // 超时，转入 SlowStart，重置探测计数器
                    self.state.store(CB_SLOW_START, Ordering::Relaxed);
                    self.slow_start_weight.reset();
                    *self.half_open_counter.lock() = (0, 0);
                    (
                        true,
                        self.slow_start_weight.current_weight(),
                        Some(("open", "slow_start")),
                    )
                } else {
                    (false, 0.0, None)
                }
            }
            CB_SLOW_START => {
                if self.slow_start_weight.is_complete() {
                    // 慢启动完成，转入 Closed
                    self.state.store(CB_CLOSED, Ordering::Relaxed);
                    (true, 1.0, Some(("slow_start", "closed")))
                } else {
                    (true, self.slow_start_weight.current_weight(), None)
                }
            }
            _ => (false, 0.0, None),
        }
    }

    /// 报告请求成功，返回状态变化
    pub fn report_success(&self) -> Option<(&'static str, &'static str)> {
        {
            let mut window = self.window.lock();
            window.record(true);
        }
        // SlowStart 中记录探测成功
        if self.state.load(Ordering::Relaxed) == CB_SLOW_START {
            self.half_open_counter.lock().0 += 1;
        }
        None
    }

    /// 报告请求失败，返回状态变化
    pub fn report_failure(&self) -> Option<(&'static str, &'static str)> {
        {
            let mut window = self.window.lock();
            window.record(false);
        }

        let state = self.state.load(Ordering::Relaxed);
        match state {
            CB_CLOSED => {
                // 检查滑动窗口成功率
                let (total, rate) = self.window.lock().success_rate();
                if total >= self.min_requests {
                    let failure_rate = 1.0 - rate;
                    if failure_rate >= (self.failure_percent as f64 / 100.0) {
                        self.state.store(CB_OPEN, Ordering::Relaxed);
                        self.opened_at
                            .store(current_epoch_secs(), Ordering::Relaxed);
                        return Some(("closed", "open"));
                    }
                }
                None
            }
            CB_SLOW_START => {
                // SlowStart 中记录探测失败，基于失败率判断是否回退 Open
                // 参考 Resilience4j：permittedNumberOfCallsInHalfOpenState + failureRateThreshold
                let mut counter = self.half_open_counter.lock();
                counter.1 += 1; // failures
                let (successes, failures) = *counter;
                let total_probes = successes + failures;
                if total_probes >= self.slow_start_min_probes {
                    let failure_rate = failures as f64 / total_probes as f64;
                    if failure_rate >= (self.slow_start_failure_percent as f64 / 100.0) {
                        drop(counter);
                        self.state.store(CB_OPEN, Ordering::Relaxed);
                        self.opened_at
                            .store(current_epoch_secs(), Ordering::Relaxed);
                        return Some(("slow_start", "open"));
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// 获取当前状态名称
    pub fn current_state(&self) -> &'static str {
        match self.state.load(Ordering::Relaxed) {
            CB_CLOSED => "closed",
            CB_OPEN => "open",
            CB_SLOW_START => "slow_start",
            _ => "unknown",
        }
    }

    /// 获取滑动窗口统计（用于 API 查询）
    pub fn window_stats(&self) -> (u32, f64) {
        self.window.lock().success_rate()
    }

    /// 用金丝雀阈值检查错误率（不改变熔断器状态）
    /// 返回 true 表示错误率超过金丝雀阈值，应触发回滚
    pub fn exceeds_canary_threshold(
        &self,
        canary_error_threshold_percent: u32,
        canary_min_requests: u32,
    ) -> bool {
        let (total, success_rate) = self.window.lock().success_rate();
        if total < canary_min_requests {
            return false;
        }
        let failure_rate = 1.0 - success_rate;
        failure_rate >= (canary_error_threshold_percent as f64 / 100.0)
    }

    /// 获取慢启动进度（0.0~1.0，非 SlowStart 状态返回 1.0）
    pub fn slow_start_progress(&self) -> f64 {
        if self.state.load(Ordering::Relaxed) != CB_SLOW_START {
            return 1.0;
        }
        let started_at = self.slow_start_weight.started_at();
        let elapsed = current_epoch_secs().saturating_sub(started_at);
        if self.slow_start_secs == 0 {
            return 1.0;
        }
        (elapsed as f64 / self.slow_start_secs as f64).min(1.0)
    }

    /// 手动重置为 Closed
    pub fn reset(&self) {
        self.state.store(CB_CLOSED, Ordering::Relaxed);
        let mut window = self.window.lock();
        *window = SlidingWindowData::new(self.window_secs);
    }
}

/// 全局熔断器表：key = "domain|upstream_target"
pub type CircuitBreakerTable = Arc<dashmap::DashMap<String, Arc<CircuitBreaker>>>;

/// 获取或创建某个后端目标的熔断器
pub fn get_or_create_breaker(
    table: &CircuitBreakerTable,
    domain: &str,
    target: &str,
    route: &CircuitBreakerRouteConfig,
) -> Arc<CircuitBreaker> {
    let key = format!("{}|{}", domain, target);
    table
        .entry(key)
        .or_insert_with(|| {
            Arc::new(CircuitBreaker::with_slow_start_config(
                route.window_secs,
                route.failure_percent,
                route.min_requests,
                route.recovery_timeout_secs,
                route.slow_start_secs,
                route.slow_start_start_percent,
                route.slow_start_failure_percent,
                route.slow_start_min_probes,
            ))
        })
        .value()
        .clone()
}

/// 报告请求结果到熔断器，返回状态变化信息（用于 Webhook 通知）
pub fn report_upstream_result(
    table: &CircuitBreakerTable,
    domain: &str,
    target: &str,
    success: bool,
) -> Option<CircuitBreakerTransition> {
    let key = format!("{}|{}", domain, target);
    if let Some(breaker) = table.get(&key) {
        let transition = if success {
            breaker.report_success()
        } else {
            breaker.report_failure()
        };
        return transition.map(|(old, new)| CircuitBreakerTransition {
            domain: domain.to_string(),
            target: target.to_string(),
            old_state: old.to_string(),
            new_state: new.to_string(),
        });
    }
    None
}

/// 熔断器状态变化事件（用于 Webhook 通知）
#[derive(Debug, Clone, serde::Serialize)]
pub struct CircuitBreakerTransition {
    pub domain: String,
    pub target: String,
    pub old_state: String,
    pub new_state: String,
}

/// 获取所有熔断器状态（用于 API）
pub fn get_all_breaker_states(table: &CircuitBreakerTable) -> Vec<CircuitBreakerStatus> {
    table
        .iter()
        .map(|entry| {
            let key = entry.key();
            let parts: Vec<&str> = key.splitn(2, '|').collect();
            let (domain, target) = if parts.len() == 2 {
                (parts[0].to_string(), parts[1].to_string())
            } else {
                (key.clone(), String::new())
            };
            let breaker = entry.value();
            let (total, success_rate) = breaker.window_stats();
            CircuitBreakerStatus {
                domain,
                target,
                state: breaker.current_state().to_string(),
                window_total_requests: total,
                window_success_rate: (success_rate * 100.0) as u32,
                slow_start_progress: (breaker.slow_start_progress() * 100.0) as u32,
            }
        })
        .collect()
}

/// 熔断器状态（API 返回）
#[derive(Debug, Clone, serde::Serialize)]
pub struct CircuitBreakerStatus {
    pub domain: String,
    pub target: String,
    pub state: String,
    pub window_total_requests: u32,
    pub window_success_rate: u32,
    pub slow_start_progress: u32,
}

// ── Load Balancer ────────────────────────────────────────────────────

/// 路由级熔断器配置（从 RouteEntry 提取，传给 LB 选择逻辑）
#[derive(Clone)]
pub struct CircuitBreakerRouteConfig {
    pub enabled: bool,
    pub window_secs: u32,
    pub failure_percent: u32,
    pub min_requests: u32,
    pub recovery_timeout_secs: u64,
    pub slow_start_secs: u64,
    pub slow_start_start_percent: f64,
    pub slow_start_failure_percent: u32,
    pub slow_start_min_probes: u32,
}

impl Default for CircuitBreakerRouteConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 30,
            failure_percent: 50,
            min_requests: 5,
            recovery_timeout_secs: 30,
            slow_start_secs: 30,
            slow_start_start_percent: 0.1,
            slow_start_failure_percent: 50,
            slow_start_min_probes: 3,
        }
    }
}

/// 负载均衡选择器
pub struct LoadBalancer {
    targets: Vec<String>,
    weights: Vec<u32>,
    policy: LbPolicy,
    counter: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LbPolicy {
    Random,
    RoundRobin,
    WeightedRandom,
    IpHash,
}

impl LbPolicy {
    pub fn parse_name(s: &str) -> Self {
        match s {
            "round_robin" => LbPolicy::RoundRobin,
            "weighted_random" => LbPolicy::WeightedRandom,
            "ip_hash" => LbPolicy::IpHash,
            _ => LbPolicy::Random,
        }
    }
}

impl LoadBalancer {
    pub fn new(upstream: &str, lb_policy: &str, lb_weights: &str) -> Self {
        let targets = parse_upstreams(upstream);
        let policy = LbPolicy::parse_name(lb_policy);
        let weights = parse_weights(lb_weights, targets.len());
        Self {
            targets,
            weights,
            policy,
            counter: AtomicU64::new(0),
        }
    }

    /// 选择一个可用的目标 upstream 地址（跳过熔断目标，慢启动降权，金丝雀渐进权重）
    /// `client_ip` 用于 ip_hash 策略
    /// `breakers` 为全局熔断器表，None 时不过滤
    /// `circuit_breaker_enabled` 为 false 时跳过熔断检查
    /// `canary_weights` 为金丝雀权重表，domain -> GradualWeight
    pub fn select_available(
        &self,
        client_ip: &std::net::IpAddr,
        breakers: Option<&CircuitBreakerTable>,
        domain: &str,
        route: &CircuitBreakerRouteConfig,
        canary_weights: Option<&dashmap::DashMap<String, GradualWeight>>,
        canary_target_index: Option<u32>,
    ) -> Option<(usize, &str)> {
        if self.targets.is_empty() {
            return None;
        }
        if !route.enabled {
            // 熔断器关闭：直接按策略选择，不检查熔断状态
            return self.select_by_policy(
                client_ip,
                &(0..self.targets.len()).collect::<Vec<_>>(),
                &[],
            );
        }
        if self.targets.len() == 1 {
            // 单目标：检查熔断状态
            if let Some(table) = breakers {
                let breaker = get_or_create_breaker(table, domain, &self.targets[0], route);
                let (available, _, _) = breaker.is_available();
                if !available {
                    return None;
                }
            }
            return Some((0, &self.targets[0]));
        }

        // 多目标：收集可用目标及慢启动权重
        let mut available: Vec<usize> = Vec::new();
        let mut slow_start_weights: Vec<f64> = Vec::new();
        if let Some(table) = breakers {
            for (i, t) in self.targets.iter().enumerate() {
                let breaker = get_or_create_breaker(table, domain, t, route);
                let (available_flag, weight, _) = breaker.is_available();
                if available_flag {
                    available.push(i);
                    slow_start_weights.push(weight);
                }
            }
        } else {
            available = (0..self.targets.len()).collect();
            slow_start_weights = vec![1.0; self.targets.len()];
        }

        // Panic 模式（Envoy 风格）：可用后端比例低于 50% 时，忽略熔断状态
        let available = if available.len() * 2 < self.targets.len() {
            tracing::warn!(
                domain = domain,
                available = available.len(),
                total = self.targets.len(),
                "Panic 模式：可用后端不足 50%，忽略熔断状态"
            );
            slow_start_weights = vec![1.0; self.targets.len()];
            (0..self.targets.len()).collect()
        } else if available.is_empty() {
            return None;
        } else {
            available
        };

        // 金丝雀权重调制：canary_pct 表示目标后端占总流量的百分比
        // 金丝雀期间忽略原始权重，目标占 canary_pct，其余均分
        if let (Some(cw_table), Some(target_idx)) = (canary_weights, canary_target_index)
            && let Some(gw) = cw_table.get(domain)
        {
            let canary_pct = gw.current_weight(); // 0.0~1.0
            let other_count = available
                .iter()
                .filter(|&&idx| idx != target_idx as usize)
                .count()
                .max(1);
            for (i, &idx) in available.iter().enumerate() {
                if idx == target_idx as usize {
                    slow_start_weights[i] = canary_pct;
                } else {
                    slow_start_weights[i] = (1.0 - canary_pct) / other_count as f64;
                }
            }
        }

        self.select_by_policy(client_ip, &available, &slow_start_weights)
    }

    /// 在给定可用索引列表中按策略选择目标
    /// `slow_start_weights` 为每个可用目标的慢启动权重 (0.0~1.0)，空数组表示忽略
    fn select_by_policy(
        &self,
        client_ip: &std::net::IpAddr,
        available: &[usize],
        slow_start_weights: &[f64],
    ) -> Option<(usize, &str)> {
        if available.is_empty() {
            return None;
        }
        let idx = match self.policy {
            LbPolicy::Random => {
                // 慢启动权重影响随机选择概率
                if !slow_start_weights.is_empty() && slow_start_weights.iter().any(|&w| w < 1.0) {
                    let avail_weights: Vec<f64> = available
                        .iter()
                        .enumerate()
                        .map(|(i, &idx)| {
                            self.weights[idx] as f64
                                * slow_start_weights.get(i).copied().unwrap_or(1.0)
                        })
                        .collect();
                    let total: f64 = avail_weights.iter().sum();
                    if total <= 0.0 {
                        0
                    } else {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos() as u64;
                        let count = self.counter.fetch_add(1, Ordering::Relaxed);
                        let mut rand_val = ((now ^ count) as f64) % total;
                        let mut chosen = 0;
                        for (i, &w) in avail_weights.iter().enumerate() {
                            if rand_val < w {
                                chosen = i;
                                break;
                            }
                            rand_val -= w;
                        }
                        chosen
                    }
                } else {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64;
                    let count = self.counter.fetch_add(1, Ordering::Relaxed);
                    ((now ^ count) as usize) % available.len()
                }
            }
            LbPolicy::RoundRobin => {
                let count = self.counter.fetch_add(1, Ordering::Relaxed);
                (count as usize) % available.len()
            }
            LbPolicy::WeightedRandom => {
                let avail_weights: Vec<f64> = available
                    .iter()
                    .enumerate()
                    .map(|(i, &idx)| {
                        let base = self.weights[idx] as f64;
                        let ss = slow_start_weights.get(i).copied().unwrap_or(1.0);
                        base * ss
                    })
                    .collect();
                let total: f64 = avail_weights.iter().sum();
                if total <= 0.0 {
                    0
                } else {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64;
                    let count = self.counter.fetch_add(1, Ordering::Relaxed);
                    let mut rand_val = ((now ^ count) as f64) % total;
                    let mut chosen = 0;
                    for (i, &w) in avail_weights.iter().enumerate() {
                        if rand_val < w {
                            chosen = i;
                            break;
                        }
                        rand_val -= w;
                    }
                    chosen
                }
            }
            LbPolicy::IpHash => {
                let hash = match client_ip {
                    std::net::IpAddr::V4(v4) => {
                        let octets = v4.octets();
                        u32::from_be_bytes(octets) as usize
                    }
                    std::net::IpAddr::V6(v6) => {
                        let segments = v6.segments();
                        segments
                            .iter()
                            .fold(0usize, |acc, &s| acc.wrapping_add(s as usize))
                    }
                };
                hash % available.len()
            }
        };

        let target_idx = available[idx];
        Some((target_idx, &self.targets[target_idx]))
    }

    /// 选择一个目标 upstream 地址（无熔断，向后兼容）
    pub fn select(&self, client_ip: &std::net::IpAddr) -> Option<&str> {
        self.select_available(
            client_ip,
            None,
            "",
            &CircuitBreakerRouteConfig::default(),
            None,
            None,
        )
        .map(|(_, t)| t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_upstreams() {
        let result = parse_upstreams("http://10.0.0.1:8080, http://10.0.0.2:8080");
        assert_eq!(result, vec!["http://10.0.0.1:8080", "http://10.0.0.2:8080"]);

        let single = parse_upstreams("http://10.0.0.1:8080");
        assert_eq!(single, vec!["http://10.0.0.1:8080"]);
    }

    #[test]
    fn test_parse_weights() {
        assert_eq!(parse_weights("3,1,2", 3), vec![3, 1, 2]);
        assert_eq!(parse_weights("", 3), vec![1, 1, 1]);
        // 数量不匹配时回退到等权
        assert_eq!(parse_weights("3,1", 3), vec![1, 1, 1]);
        // 非法值被过滤导致数量不匹配
        assert_eq!(parse_weights("3,abc,2", 3), vec![1, 1, 1]);
        // 0 权重被过滤
        assert_eq!(parse_weights("3,0,2", 3), vec![1, 1, 1]);
    }

    #[test]
    fn test_single_target() {
        let lb = LoadBalancer::new("http://10.0.0.1:8080", "random", "");
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(lb.select(&ip), Some("http://10.0.0.1:8080"));
    }

    #[test]
    fn test_weighted_random_distribution() {
        let lb = LoadBalancer::new(
            "http://10.0.0.1:8080,http://10.0.0.2:8080",
            "weighted_random",
            "9,1",
        );
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        // 多次选择，权重9:1应该大部分选到第一个
        let mut count_first = 0;
        for _ in 0..1000 {
            if lb.select(&ip) == Some("http://10.0.0.1:8080") {
                count_first += 1;
            }
        }
        // 允许一定波动，但 9:1 比例下第一个应该占绝大多数
        assert!(
            count_first > 800,
            "Expected >800 hits on first target, got {}",
            count_first
        );
    }

    #[test]
    fn test_ip_hash_consistency() {
        let lb = LoadBalancer::new("http://10.0.0.1:8080,http://10.0.0.2:8080", "ip_hash", "");
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 42));
        let first = lb.select(&ip);
        // 同一 IP 多次选择应始终返回同一目标
        for _ in 0..100 {
            assert_eq!(lb.select(&ip), first);
        }
    }

    // ── 熔断器状态机测试 ──────────────────────────────────────────────

    /// 辅助：创建短恢复窗口的熔断器（1秒），方便测试时间相关逻辑
    fn fast_breaker() -> CircuitBreaker {
        CircuitBreaker::new(1, 100, 1, 1, 1) // 1秒窗口, 100%失败率, 1次请求即评估, 1秒恢复, 1秒慢启动
    }

    /// 辅助：创建 N 次失败即熔断的熔断器（基于失败率）
    /// window_secs=1, min_requests=N, failure_percent=100, recovery=30s
    fn threshold_breaker(min_requests: u32) -> CircuitBreaker {
        CircuitBreaker::new(1, 100, min_requests, 30, 30)
    }

    #[test]
    fn test_circuit_breaker_initial_state() {
        let breaker = CircuitBreaker::new(30, 50, 5, 30, 30);
        assert_eq!(breaker.current_state(), "closed");
        let (total, _) = breaker.window_stats();
        assert_eq!(total, 0);
        let (available, _weight, transition) = breaker.is_available();
        assert!(available);
        assert!(transition.is_none());
    }

    #[test]
    fn test_circuit_breaker_closed_to_open() {
        // 连续失败达到阈值，从 closed 转为 open
        let breaker = threshold_breaker(3);

        // 前2次失败不触发（min_requests=3）
        assert!(breaker.report_failure().is_none());
        assert_eq!(breaker.current_state(), "closed");
        assert!(breaker.report_failure().is_none());
        assert_eq!(breaker.current_state(), "closed");

        // 第3次失败触发熔断（min_requests=3, failure_percent=100）
        let transition = breaker.report_failure();
        assert!(transition.is_some());
        let (old, new) = transition.unwrap();
        assert_eq!(old, "closed");
        assert_eq!(new, "open");
        assert_eq!(breaker.current_state(), "open");

        // open 状态下不可用
        let (available, _, _) = breaker.is_available();
        assert!(!available);
    }

    #[test]
    fn test_circuit_breaker_open_to_slow_start_after_timeout() {
        // 熔断超时后，is_available 触发 open → slow_start
        let breaker = fast_breaker(); // 1秒恢复窗口

        // 触发熔断
        breaker.report_failure();
        assert_eq!(breaker.current_state(), "open");

        // 立即检查，仍不可用
        let (available, _, _) = breaker.is_available();
        assert!(!available);

        // 等待超时
        std::thread::sleep(std::time::Duration::from_millis(1100));

        // 检查可用性，触发 open → slow_start
        let (available, weight, transition) = breaker.is_available();
        assert!(available);
        assert!(weight > 0.0);
        assert!(transition.is_some());
        let (old, new) = transition.unwrap();
        assert_eq!(old, "open");
        assert_eq!(new, "slow_start");
        assert_eq!(breaker.current_state(), "slow_start");
    }

    #[test]
    fn test_circuit_breaker_slow_start_to_closed_on_success() {
        // slow_start 中成功不提前转 closed（由时间决定）
        let breaker = fast_breaker();

        // 触发熔断
        breaker.report_failure();

        // 等待超时进入 slow_start
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let (_, _, _) = breaker.is_available();
        assert_eq!(breaker.current_state(), "slow_start");

        // 报告成功，不产生状态变化（slow_start 由时间自动转 closed）
        let transition = breaker.report_success();
        assert!(transition.is_none());
    }

    #[test]
    fn test_circuit_breaker_slow_start_failure_rate_threshold() {
        // slow_start 中单次失败不回退 Open（需达到失败率阈值 + 最少探测数）
        // 使用 slow_start_min_probes=3, slow_start_failure_percent=50
        let breaker = CircuitBreaker::with_slow_start_config(
            1, 100, 1, 1, 1,   // window, failure%, min_reqs, recovery, slow_start_secs
            0.1, // start_percent
            50,  // slow_start_failure_percent
            3,   // slow_start_min_probes
        );

        // 触发熔断
        breaker.report_failure();
        assert_eq!(breaker.current_state(), "open");

        // 等待超时进入 slow_start
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let _ = breaker.is_available();
        assert_eq!(breaker.current_state(), "slow_start");

        // 第 1 次失败：探测数=1 < min_probes=3，不回退
        let transition = breaker.report_failure();
        assert!(transition.is_none());
        assert_eq!(breaker.current_state(), "slow_start");

        // 第 2 次成功：探测数=2 < min_probes=3
        let transition = breaker.report_success();
        assert!(transition.is_none());

        // 第 3 次失败：探测数=3, 失败率=2/3=66.7% > 50%，回退 Open
        let transition = breaker.report_failure();
        assert!(transition.is_some());
        let (old, new) = transition.unwrap();
        assert_eq!(old, "slow_start");
        assert_eq!(new, "open");
        assert_eq!(breaker.current_state(), "open");
    }

    #[test]
    fn test_circuit_breaker_slow_start_failure_rate_below_threshold() {
        // slow_start 中失败率未超阈值，不回退 Open
        let breaker = CircuitBreaker::with_slow_start_config(
            1, 100, 1, 1, 1, 0.1, 50, // 50% 阈值
            3,  // 最少 3 次探测
        );

        // 触发熔断 → 等待进入 slow_start
        breaker.report_failure();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let _ = breaker.is_available();
        assert_eq!(breaker.current_state(), "slow_start");

        // 2 成功 + 1 失败 = 失败率 1/3 = 33.3% < 50%，不回退
        breaker.report_success();
        breaker.report_success();
        let transition = breaker.report_failure();
        assert!(transition.is_none());
        assert_eq!(breaker.current_state(), "slow_start");
    }

    #[test]
    fn test_circuit_breaker_success_no_transition_in_closed() {
        // closed 状态下成功不产生状态变化
        let breaker = CircuitBreaker::new(30, 50, 5, 30, 30);
        let transition = breaker.report_success();
        assert!(transition.is_none());
    }

    #[test]
    fn test_circuit_breaker_failure_in_open_no_transition() {
        // open 状态下继续报告失败不产生额外状态变化
        let breaker = threshold_breaker(1);
        breaker.report_failure();
        assert_eq!(breaker.current_state(), "open");

        // open 状态下继续报告失败
        let transition = breaker.report_failure();
        assert!(transition.is_none()); // 已经是 open，不再变化
    }

    #[test]
    fn test_circuit_breaker_manual_reset() {
        let breaker = threshold_breaker(1);
        breaker.report_failure();
        assert_eq!(breaker.current_state(), "open");

        breaker.reset();
        assert_eq!(breaker.current_state(), "closed");
        let (total, _) = breaker.window_stats();
        assert_eq!(total, 0);
        let (available, _, _) = breaker.is_available();
        assert!(available);
    }

    #[test]
    fn test_circuit_breaker_threshold_boundary() {
        // min_requests=1：一次失败即熔断
        let breaker = threshold_breaker(1);
        let transition = breaker.report_failure();
        assert!(transition.is_some());
        assert_eq!(breaker.current_state(), "open");

        // min_requests=5：需要5次
        let breaker5 = threshold_breaker(5);
        for _ in 0..4 {
            assert!(breaker5.report_failure().is_none());
        }
        assert_eq!(breaker5.current_state(), "closed");
        let transition = breaker5.report_failure();
        assert!(transition.is_some());
        assert_eq!(breaker5.current_state(), "open");
    }

    #[test]
    fn test_circuit_breaker_full_lifecycle() {
        // 完整生命周期：closed → open → slow_start → closed
        let breaker = fast_breaker();

        // 1. 正常状态
        assert_eq!(breaker.current_state(), "closed");

        // 2. 失败触发熔断
        breaker.report_failure();
        assert_eq!(breaker.current_state(), "open");

        // 3. 等待恢复窗口
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let (available, _, _) = breaker.is_available();
        assert!(available);
        assert_eq!(breaker.current_state(), "slow_start");

        // 4. 等待慢启动完成
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let (available, _, transition) = breaker.is_available();
        assert!(available);
        // 慢启动超时后转 closed
        if let Some((old, new)) = transition {
            assert_eq!(old, "slow_start");
            assert_eq!(new, "closed");
        }
    }

    #[test]
    fn test_circuit_breaker_full_lifecycle_with_retry_failure() {
        // 完整生命周期：closed → open → slow_start → open（试探失败率超阈值）
        // 使用 slow_start_min_probes=1, slow_start_failure_percent=100（最激进策略，1次失败即回退）
        let breaker = CircuitBreaker::with_slow_start_config(
            1, 100, 1, 1, 1, 0.1,
            100, // 100% 失败率阈值（所有探测都失败才回退）
            1,   // 最少 1 次探测
        );

        breaker.report_failure();
        assert_eq!(breaker.current_state(), "open");

        std::thread::sleep(std::time::Duration::from_millis(1100));
        let _ = breaker.is_available();
        assert_eq!(breaker.current_state(), "slow_start");

        // 1 次失败：探测数=1 >= min_probes=1, 失败率=100% >= 100%，回退 Open
        let transition = breaker.report_failure();
        assert_eq!(transition, Some(("slow_start", "open")));
        assert_eq!(breaker.current_state(), "open");
    }

    // ── 熔断器表 + report_upstream_result 测试 ──────────────────────

    #[test]
    fn test_report_upstream_result_no_transition() {
        let table: CircuitBreakerTable = Arc::new(dashmap::DashMap::new());
        let result = report_upstream_result(&table, "example.com", "10.0.0.1:8080", false);
        // 表中没有对应 breaker，返回 None
        assert!(result.is_none());
    }

    #[test]
    fn test_report_upstream_result_with_transition() {
        let table: CircuitBreakerTable = Arc::new(dashmap::DashMap::new());
        let route = CircuitBreakerRouteConfig::default();
        let _breaker = get_or_create_breaker(&table, "example.com", "10.0.0.1:8080", &route);

        // 前2次失败不触发（min_requests=5 by default）
        assert!(report_upstream_result(&table, "example.com", "10.0.0.1:8080", false).is_none());
        assert!(report_upstream_result(&table, "example.com", "10.0.0.1:8080", false).is_none());
        // 继续失败直到触发（failure_percent=50, min_requests=5）
        assert!(report_upstream_result(&table, "example.com", "10.0.0.1:8080", false).is_none());
        assert!(report_upstream_result(&table, "example.com", "10.0.0.1:8080", false).is_none());
        // 第5次失败，5/5=100%失败率 >= 50%，触发 closed → open
        let got_transition = report_upstream_result(&table, "example.com", "10.0.0.1:8080", false);
        assert!(got_transition.is_some());
        let t = got_transition.unwrap();
        assert_eq!(t.domain, "example.com");
        assert_eq!(t.target, "10.0.0.1:8080");
        assert_eq!(t.old_state, "closed");
        assert_eq!(t.new_state, "open");

        // 验证最终状态确实是 Open
        let breaker = table.get("example.com|10.0.0.1:8080").unwrap();
        assert_eq!(breaker.current_state(), "open");
    }

    #[test]
    fn test_get_all_breaker_states() {
        let table: CircuitBreakerTable = Arc::new(dashmap::DashMap::new());
        let route = CircuitBreakerRouteConfig::default();
        get_or_create_breaker(&table, "a.com", "10.0.0.1:80", &route);
        get_or_create_breaker(&table, "b.com", "10.0.0.2:80", &route);

        let states = get_all_breaker_states(&table);
        assert_eq!(states.len(), 2);
    }

    // ── 负载均衡 + 熔断器集成测试 ──────────────────────────────────

    #[test]
    fn test_select_available_skips_open_breaker() {
        let lb = LoadBalancer::new(
            "http://10.0.0.1:8080,http://10.0.0.2:8080,http://10.0.0.3:8080",
            "round_robin",
            "",
        );
        let table: CircuitBreakerTable = Arc::new(dashmap::DashMap::new());
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        let route = CircuitBreakerRouteConfig {
            enabled: true,
            window_secs: 1,
            failure_percent: 100,
            min_requests: 1,
            recovery_timeout_secs: 30,
            slow_start_secs: 30,
            slow_start_start_percent: 0.1,
            slow_start_failure_percent: 50,
            slow_start_min_probes: 3,
        };

        // 熔断第二个后端
        let breaker = get_or_create_breaker(&table, "test.com", "http://10.0.0.2:8080", &route);
        breaker.report_failure();
        assert_eq!(breaker.current_state(), "open");

        // 选择应该只返回第一个或第三个
        for _ in 0..20 {
            let result = lb.select_available(&ip, Some(&table), "test.com", &route, None, None);
            assert!(result.is_some());
            let (_, target) = result.unwrap();
            assert_ne!(target, "http://10.0.0.2:8080", "不应选择已熔断的后端");
        }
    }

    #[test]
    fn test_select_available_all_open_returns_none() {
        let lb = LoadBalancer::new("http://10.0.0.1:8080", "random", "");
        let table: CircuitBreakerTable = Arc::new(dashmap::DashMap::new());
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        let route = CircuitBreakerRouteConfig {
            enabled: true,
            window_secs: 1,
            failure_percent: 100,
            min_requests: 1,
            recovery_timeout_secs: 30,
            slow_start_secs: 30,
            slow_start_start_percent: 0.1,
            slow_start_failure_percent: 50,
            slow_start_min_probes: 3,
        };

        // 熔断唯一的后端
        let breaker = get_or_create_breaker(&table, "test.com", "http://10.0.0.1:8080", &route);
        breaker.report_failure();

        let result = lb.select_available(&ip, Some(&table), "test.com", &route, None, None);
        assert!(result.is_none(), "所有后端熔断时应返回 None");
    }

    #[test]
    fn test_select_available_panic_mode() {
        // 3个后端中2个熔断（<50%），触发 Panic 模式
        let lb = LoadBalancer::new(
            "http://10.0.0.1:8080,http://10.0.0.2:8080,http://10.0.0.3:8080",
            "round_robin",
            "",
        );
        let table: CircuitBreakerTable = Arc::new(dashmap::DashMap::new());
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        let route = CircuitBreakerRouteConfig {
            enabled: true,
            window_secs: 1,
            failure_percent: 100,
            min_requests: 1,
            recovery_timeout_secs: 30,
            slow_start_secs: 30,
            slow_start_start_percent: 0.1,
            slow_start_failure_percent: 50,
            slow_start_min_probes: 3,
        };

        // 熔断2个后端
        for target in &["http://10.0.0.1:8080", "http://10.0.0.2:8080"] {
            let breaker = get_or_create_breaker(&table, "test.com", target, &route);
            breaker.report_failure();
        }

        // Panic 模式：仍能选到后端（包括熔断的）
        let result = lb.select_available(&ip, Some(&table), "test.com", &route, None, None);
        assert!(result.is_some(), "Panic 模式下应返回后端");
    }

    // ── 补充缺失用例 ──────────────────────────────────────────────

    #[test]
    fn test_circuit_breaker_mixed_success_failure() {
        // 混合成功/失败场景：5 次请求中 3 次失败 2 次成功，失败率 60% > 50%
        let breaker = CircuitBreaker::new(30, 50, 5, 30, 30); // 50% 阈值, 5 次最少请求

        // 2 次成功
        breaker.report_success();
        breaker.report_success();
        // 3 次失败
        assert!(breaker.report_failure().is_none()); // 3/5=60% > 50%, 但 total=3 < min_requests=5
        assert!(breaker.report_failure().is_none()); // 4/5=80% > 50%, 但 total=4 < min_requests=5
        let transition = breaker.report_failure(); // 5/5=100% > 50%, total=5 >= min_requests=5
        // 注意：成功也计数了，所以 total=5, failures=3, failure_rate=3/5=60% > 50%
        assert!(
            transition.is_some(),
            "混合场景下失败率 60% > 50% 应触发熔断"
        );
        assert_eq!(breaker.current_state(), "open");
    }

    #[test]
    fn test_circuit_breaker_success_prevents_trip() {
        // 成功请求阻止熔断：5 次请求中 2 次失败 3 次成功，失败率 40% < 50%
        let breaker = CircuitBreaker::new(30, 50, 5, 30, 30);

        breaker.report_success();
        breaker.report_success();
        breaker.report_success();
        breaker.report_failure();
        let transition = breaker.report_failure(); // total=5, failures=2, rate=40% < 50%
        assert!(transition.is_none(), "失败率 40% < 50% 不应触发熔断");
        assert_eq!(breaker.current_state(), "closed");
    }

    #[test]
    fn test_circuit_breaker_empty_upstream() {
        // 空 upstream 列表
        let lb = LoadBalancer::new("", "random", "");
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(lb.select(&ip), None);
    }

    #[test]
    fn test_circuit_breaker_exceeds_canary_threshold() {
        let breaker = CircuitBreaker::new(30, 50, 3, 30, 30);
        // 3 次失败
        breaker.report_failure();
        breaker.report_failure();
        breaker.report_failure();
        // 金丝雀阈值检查：失败率 100% > 50%，min_requests=3
        assert!(breaker.exceeds_canary_threshold(50, 3));
    }

    #[test]
    fn test_circuit_breaker_exceeds_canary_threshold_below_min() {
        let breaker = CircuitBreaker::new(30, 50, 5, 30, 30);
        breaker.report_failure();
        // 请求次数不够
        assert!(!breaker.exceeds_canary_threshold(50, 3));
    }

    #[test]
    fn test_gradual_weight_progress() {
        let gw = GradualWeight::new(0.0, 1.0, 10);
        // 初始权重应接近 0
        let w = gw.current_weight();
        assert!(w < 0.5, "初始权重应接近 0，实际为 {}", w);
    }

    #[test]
    fn test_gradual_weight_complete() {
        let gw = GradualWeight::new(0.0, 1.0, 1);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(gw.is_complete());
        assert!((gw.current_weight() - 1.0).abs() < 0.01);
    }

    #[test]
    fn test_parse_upstreams_empty() {
        assert!(parse_upstreams("").is_empty());
        assert!(parse_upstreams("   ").is_empty());
    }

    #[test]
    fn test_parse_weights_zero_filtered() {
        // 0 权重被过滤，导致数量不匹配，回退到等权
        assert_eq!(parse_weights("3,0,2", 3), vec![1, 1, 1]);
    }

    #[test]
    fn test_lb_policy_parse() {
        assert_eq!(LbPolicy::parse_name("round_robin"), LbPolicy::RoundRobin);
        assert_eq!(
            LbPolicy::parse_name("weighted_random"),
            LbPolicy::WeightedRandom
        );
        assert_eq!(LbPolicy::parse_name("ip_hash"), LbPolicy::IpHash);
        assert_eq!(LbPolicy::parse_name("random"), LbPolicy::Random);
        assert_eq!(LbPolicy::parse_name("unknown"), LbPolicy::Random);
    }

    #[test]
    fn test_round_robin_policy() {
        let lb = LoadBalancer::new("http://a:80,http://b:80", "round_robin", "");
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        let first = lb.select(&ip);
        let second = lb.select(&ip);
        // round_robin 应交替选择
        assert_ne!(first, second);
        // 第三次应回到第一个
        let third = lb.select(&ip);
        assert_eq!(first, third);
    }
}
