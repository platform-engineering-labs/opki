//! Publishing to Amazon Route 53.

use super::publish::{Change, TxtBackend};
use super::records::{TxtRrset, txt_presentation as quote};
use crate::{Error, Result};
use aws_sdk_route53::{
    Client,
    error::DisplayErrorContext,
    types::{
        self, ChangeAction, ChangeBatch, ChangeStatus, ResourceRecord, ResourceRecordSet, RrType,
    },
};
use std::time::Duration;
use tokio::sync::OnceCell;

/// Route 53 counts a value as submitted: 255-byte strings, each quoted, separated by spaces.
/// 3,953 characters of content is the most that stays within its 4,000.
const MAX_VALUE_LEN: usize = 3953;
/// A record set may hold 32,000 characters; seven full values fit.
const MAX_RRSET_LEN: usize = 7 * MAX_VALUE_LEN;
/// Route 53 accepts at most this many changes in one request.
const MAX_BATCH: usize = 500;
/// Used when nothing configures a region. Route 53 is global, so this affects
/// only the SDK's own configuration.
const DEFAULT_REGION: &str = "us-west-2";

/// The Route 53 backend.
///
/// Credentials come from the usual AWS sources (environment, profile, role).
/// The hosted zone is found by longest-suffix match on the name being changed,
/// unless a zone id is given.
pub struct Route53 {
    client: Client,
    zone_id: Option<String>,
    zones: OnceCell<Vec<(String, String)>>,
    sync_timeout: Duration,
}

fn aws(e: impl std::error::Error) -> Error {
    Error::Backend(format!("Route 53: {}", DisplayErrorContext(e)))
}

/// The reverse of the presentation form: join the quoted strings of a presentation-form value.
fn unquote(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes().peekable();
    let mut inside = false;
    while let Some(b) = bytes.next() {
        match b {
            b'"' => inside = !inside,
            b'\\' if inside => {
                let digits: Vec<u8> = std::iter::from_fn(|| bytes.next_if(|d| d.is_ascii_digit()))
                    .take(3)
                    .collect();
                if digits.len() == 3 {
                    let text = std::str::from_utf8(&digits).expect("digits are ASCII");
                    out.push(u8::from_str_radix(text, 8).unwrap_or(b'?'));
                } else {
                    out.extend(digits);
                    if let Some(next) = bytes.next() {
                        out.push(next);
                    }
                }
            }
            other if inside => out.push(other),
            _ => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Route 53 writes names with a trailing dot and unusual characters as octal escapes.
fn plain_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.trim_end_matches('.').chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let digits: String = std::iter::from_fn(|| chars.next_if(|d| d.is_ascii_digit()))
                .take(3)
                .collect();
            match u8::from_str_radix(&digits, 8) {
                Ok(b) if digits.len() == 3 => out.push(b as char),
                _ => out.push_str(&digits),
            }
        } else {
            out.push(c);
        }
    }
    out.to_ascii_lowercase()
}

fn to_sdk(set: &TxtRrset) -> Result<ResourceRecordSet> {
    let mut b = ResourceRecordSet::builder()
        .name(format!("{}.", set.name))
        .r#type(RrType::Txt)
        .ttl(i64::from(set.ttl));
    for value in &set.values {
        b = b.resource_records(
            ResourceRecord::builder()
                .value(quote(value))
                .build()
                .map_err(aws)?,
        );
    }
    b.build().map_err(aws)
}

impl Route53 {
    /// A backend using the given AWS configuration.
    pub fn new(config: &aws_config::SdkConfig, zone_id: Option<String>) -> Route53 {
        Route53 {
            client: Client::new(config),
            zone_id: zone_id.map(|id| id.trim_start_matches("/hostedzone/").to_string()),
            zones: OnceCell::new(),
            sync_timeout: Duration::from_secs(300),
        }
    }

    /// A backend configured from the environment (credentials, profile, region).
    pub async fn from_env(zone_id: Option<String>) -> Route53 {
        let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
        let probe = aws_config::load_from_env().await;
        if probe.region().is_none() {
            loader = loader.region(aws_config::Region::new(DEFAULT_REGION));
        }
        Route53::new(&loader.load().await, zone_id)
    }

    /// How long `apply` waits for Route 53 to report a change in sync. Default: five minutes.
    pub fn sync_timeout(mut self, timeout: Duration) -> Route53 {
        self.sync_timeout = timeout;
        self
    }

    /// Every public hosted zone, as (name without trailing dot, id).
    async fn zones(&self) -> Result<&[(String, String)]> {
        self.zones
            .get_or_try_init(|| async {
                let mut out = vec![];
                let mut marker: Option<String> = None;
                loop {
                    let page = self
                        .client
                        .list_hosted_zones()
                        .set_marker(marker)
                        .send()
                        .await
                        .map_err(aws)?;
                    for zone in page.hosted_zones() {
                        if zone.config().is_some_and(|c| c.private_zone()) {
                            continue;
                        }
                        out.push((
                            plain_name(zone.name()),
                            zone.id().trim_start_matches("/hostedzone/").to_string(),
                        ));
                    }
                    if !page.is_truncated() {
                        break;
                    }
                    marker = page.next_marker().map(str::to_string);
                }
                Ok(out)
            })
            .await
            .map(Vec::as_slice)
    }

    /// The hosted zone a name belongs to: the given one, or the longest matching suffix.
    async fn zone_for(&self, name: &str) -> Result<String> {
        if let Some(id) = &self.zone_id {
            return Ok(id.clone());
        }
        self.zones()
            .await?
            .iter()
            .filter(|(zone, _)| name == zone || name.ends_with(&format!(".{zone}")))
            .max_by_key(|(zone, _)| zone.len())
            .map(|(_, id)| id.clone())
            .ok_or_else(|| Error::Backend(format!("Route 53: no public hosted zone holds {name}")))
    }

    async fn list_in(&self, zone: &str, under: &str) -> Result<Vec<TxtRrset>> {
        let suffix = format!(".{under}");
        let mut out = vec![];
        // Route 53 orders names by reversed labels, so everything at or below `under` is
        // contiguous, starting at `under` itself
        let (mut next_name, mut next_type) = (Some(format!("{under}.")), None);
        loop {
            let page = self
                .client
                .list_resource_record_sets()
                .hosted_zone_id(zone)
                .set_start_record_name(next_name)
                .set_start_record_type(next_type)
                .send()
                .await
                .map_err(aws)?;
            for set in page.resource_record_sets() {
                let name = plain_name(set.name());
                if name != under && !name.ends_with(&suffix) {
                    return Ok(out);
                }
                if set.r#type() == &RrType::Txt {
                    out.push(TxtRrset {
                        name,
                        ttl: set.ttl().and_then(|t| u32::try_from(t).ok()).unwrap_or(0),
                        values: set
                            .resource_records()
                            .iter()
                            .map(|r| unquote(r.value()))
                            .collect(),
                    });
                }
            }
            if !page.is_truncated() {
                return Ok(out);
            }
            next_name = page.next_record_name().map(str::to_string);
            next_type = page.next_record_type().cloned();
        }
    }

    async fn wait_in_sync(&self, change_id: &str) -> Result<()> {
        let deadline = tokio::time::Instant::now() + self.sync_timeout;
        loop {
            let status = self
                .client
                .get_change()
                .id(change_id)
                .send()
                .await
                .map_err(aws)?;
            if status
                .change_info()
                .is_some_and(|c| c.status() == &ChangeStatus::Insync)
            {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Backend(format!(
                    "Route 53 accepted the change but did not report it in sync within {:?}",
                    self.sync_timeout
                )));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

impl TxtBackend for Route53 {
    fn max_value_len(&self) -> usize {
        MAX_VALUE_LEN
    }

    fn max_rrset_len(&self) -> usize {
        MAX_RRSET_LEN
    }

    async fn list(&self, under: &str) -> Result<Vec<TxtRrset>> {
        let zone = self.zone_for(under).await?;
        self.list_in(&zone, under).await
    }

    async fn apply(&self, changes: &[Change]) -> Result<()> {
        // group by hosted zone; a delete has to name the record set exactly as it is now
        let mut by_zone: std::collections::BTreeMap<String, Vec<types::Change>> =
            Default::default();
        for change in changes {
            let zone = self.zone_for(change.name()).await?;
            let (action, set) = match change {
                Change::Upsert(set) => (ChangeAction::Upsert, to_sdk(set)?),
                Change::Delete { name } => {
                    let current = self
                        .list_in(&zone, name)
                        .await?
                        .into_iter()
                        .find(|s| &s.name == name);
                    let Some(current) = current else { continue };
                    (ChangeAction::Delete, to_sdk(&current)?)
                }
            };
            let change = types::Change::builder()
                .action(action)
                .resource_record_set(set)
                .build()
                .map_err(aws)?;
            by_zone.entry(zone).or_default().push(change);
        }
        let mut pending = vec![];
        for (zone, changes) in by_zone {
            for batch in changes.chunks(MAX_BATCH) {
                let batch = ChangeBatch::builder()
                    .set_changes(Some(batch.to_vec()))
                    .build()
                    .map_err(aws)?;
                let out = self
                    .client
                    .change_resource_record_sets()
                    .hosted_zone_id(&zone)
                    .change_batch(batch)
                    .send()
                    .await
                    .map_err(aws)?;
                if let Some(info) = out.change_info() {
                    pending.push(info.id().to_string());
                }
            }
        }
        for id in pending {
            self.wait_in_sync(&id).await?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Route53 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Route53")
            .field("zone_id", &self.zone_id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_round_trips() {
        let long = "v=opki1; k=cert; p=1/1; c=".to_string() + &"A".repeat(600);
        for value in [
            "",
            "short",
            "with \"quotes\" and \\ backslash",
            "caf\u{e9}",
            &long,
        ] {
            assert_eq!(unquote(&quote(value)), value, "{value:?}");
        }
        // 255-byte strings, each quoted, separated by spaces
        let quoted = quote(&long);
        let parts: Vec<&str> = quoted.split("\" \"").collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].len(), 256);
        // a full-size value lands exactly on Route 53's limit
        assert_eq!(quote(&"A".repeat(MAX_VALUE_LEN)).len(), 4000);
        assert!(quote(&"A".repeat(MAX_VALUE_LEN + 1)).len() > 4000);
    }

    #[test]
    fn names_are_normalised() {
        assert_eq!(plain_name("_opki.Formae.IO."), "_opki.formae.io");
        assert_eq!(plain_name("\\052.formae.io."), "*.formae.io");
    }
}
