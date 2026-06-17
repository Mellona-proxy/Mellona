#![allow(clippy::unnecessary_sort_by)]

mod netlink_monitor;
mod runner;

pub use netlink_monitor::IpChangeEvent;
pub use runner::DdnsDomainEntry;
pub use runner::DetectedIp;
pub use runner::detect_auto_ip;
pub use runner::detect_interface_ips;
pub use runner::run_task_manually;
pub use runner::start_ddns_task;
pub use runner::validate_ip;
pub use runner::validate_ip_detect_url;
