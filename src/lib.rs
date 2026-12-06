//! HAProxy denylist sink for `laravel-rust-scanner-guard`: every banned IP and `ip_blocklist` entry in an HAProxy ACL file (one IP or CIDR per line).

use std::path::PathBuf;

use laravel::config::{Config, Env};
use laravel::container::Container;
use laravel::foundation::ServiceProvider;
use laravel_rust_scanner_guard::{
    DenylistEntry, DenylistSink, ScannerGuard, SinkFuture, comment, sync_file,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaproxyConfig {
    /// `SCANNER_GUARD_HAPROXY_PATH`, default `storage/app/scanner-guard/haproxy-denylist.lst` (relative to
    /// the working directory). Include it from the server config.
    pub path: PathBuf,
    /// `SCANNER_GUARD_HAPROXY_RELOAD_COMMAND`, e.g. `sudo systemctl reload haproxy`. `None` = no reload.
    pub reload_command: Option<String>,
}

impl Default for HaproxyConfig {
    fn default() -> Self {
        Self {
            path: "storage/app/scanner-guard/haproxy-denylist.lst".into(),
            reload_command: None,
        }
    }
}

/// One IP or CIDR per line, each after its comment line (HAProxy reads a trailing comment as
/// part of the IP).
#[must_use]
pub fn contents(entries: &[DenylistEntry]) -> String {
    if entries.is_empty() {
        return "# nothing banned\n".into();
    }
    entries
        .iter()
        .map(|entry| format!("{}\n{}\n", comment(entry), entry.ip))
        .collect()
}

pub struct HaproxySink {
    config: HaproxyConfig,
}

impl HaproxySink {
    #[must_use]
    pub fn new(config: HaproxyConfig) -> Self {
        Self { config }
    }
}

impl DenylistSink for HaproxySink {
    fn name(&self) -> &str {
        "haproxy"
    }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(async move {
            sync_file(
                &self.config.path,
                &contents(entries),
                self.config.reload_command.as_deref(),
            )
        })
    }
}

/// Reads `SCANNER_GUARD_HAPROXY_*` and adds [`HaproxySink`] to the registered `ScannerGuard`.
pub struct ScannerGuardHaproxyServiceProvider;

impl ServiceProvider for ScannerGuardHaproxyServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let filled = |name: &str| env.get::<String>(name).filter(|v| !v.trim().is_empty());
        config.set(HaproxyConfig {
            path: filled("SCANNER_GUARD_HAPROXY_PATH")
                .map_or_else(|| HaproxyConfig::default().path, PathBuf::from),
            reload_command: filled("SCANNER_GUARD_HAPROXY_RELOAD_COMMAND"),
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<HaproxyConfig>().clone();
        app.resolve::<ScannerGuard>()
            .await?
            .add_sink(HaproxySink::new(config));
        Ok(())
    }
}
