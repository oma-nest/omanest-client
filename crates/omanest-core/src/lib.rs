//! Wire format for the local preview. A cached snapshot does not imply enforcement.
pub mod account_binding;

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub schema_version: u32,
    pub device_id: String,
    pub revision: u64,
    pub profiles: Vec<Profile>,
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub revision: u64,
    pub name: String,
    pub layout: String,
    pub daily_minutes: u16,
    pub paused: bool,
    pub allowed_apps: Vec<String>,
    pub allowed_hosts: Vec<String>,
}
fn text(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 120 && !s.chars().any(char::is_control)
}
fn host(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
impl Profile {
    fn valid(&self) -> bool {
        text(&self.id)
            && text(&self.name)
            && self.revision > 0
            && matches!(self.layout.as_str(), "guided" | "standard")
            && (1..=1440).contains(&self.daily_minutes)
            && self.allowed_apps.len() <= 100
            && self.allowed_hosts.len() <= 100
            && self.allowed_hosts.iter().all(|h| host(h))
            && self.allowed_apps.iter().all(|a| {
                a.len() <= 100
                    && a.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                    && a.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            })
    }
}
impl Policy {
    pub fn accepts(&self, device: &str, previous: Option<&Self>) -> bool {
        let mut ids = HashSet::new();
        self.schema_version == 1
            && self.device_id == device
            && self.revision > 0
            && !self.profiles.is_empty()
            && self.profiles.iter().all(|p| p.valid() && ids.insert(&p.id))
            && previous.is_none_or(|old| {
                if self.revision <= old.revision {
                    return self == old;
                }
                let prior: HashMap<_, _> = old.profiles.iter().map(|p| (&p.id, p)).collect();
                self.profiles.iter().all(|p| {
                    prior
                        .get(&p.id)
                        .is_none_or(|before| p.revision > before.revision || p == *before)
                })
            })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> Policy {
        serde_json::from_value(serde_json::json!({
          "schemaVersion":1,"deviceId":"desktop","revision":2,
          "profiles":[{"id":"a","name":"A","revision":1,"layout":"guided","dailyMinutes":60,"paused":false,"allowedApps":["drawing"],"allowedHosts":["school.example"]}]
        })).unwrap()
    }
    #[test]
    fn validates_before_replacing_a_cache() {
        let p = example();
        assert!(p.accepts("desktop", None));
        assert!(p.accepts("desktop", Some(&p)));
        assert!(!p.accepts("another", None));
        let mut v = example();
        v.revision = 1;
        assert!(!v.accepts("desktop", Some(&p)));
        let mut v = example();
        v.profiles[0].paused = true;
        assert!(!v.accepts("desktop", Some(&p)));
        v.revision += 1;
        v.profiles[0].revision += 1;
        assert!(v.accepts("desktop", Some(&p)));
        v.schema_version = 2;
        assert!(!v.accepts("desktop", None));
    }
    #[test]
    fn device_update_cannot_roll_back_a_child_or_change_same_revision() {
        let mut old = example();
        old.profiles[0].revision = 2;
        let mut next = example();
        next.revision += 1;
        assert!(!next.accepts("desktop", Some(&old)));
        next.profiles[0].revision = 2;
        assert!(next.accepts("desktop", Some(&old)));
        next.profiles[0].daily_minutes = 15;
        assert!(!next.accepts("desktop", Some(&old)));
        next.profiles[0].revision += 1;
        assert!(next.accepts("desktop", Some(&old)));
    }
    #[test]
    fn invalid_assignments_are_rejected() {
        let mut p = example();
        p.profiles.extend(example().profiles);
        assert!(!p.accepts("desktop", None));
        p.profiles.clear();
        assert!(!p.accepts("desktop", None));
        for field in [
            "name",
            "dailyMinutes",
            "allowedHosts",
            "allowedApps",
            "layout",
            "revision",
        ] {
            let mut v = serde_json::to_value(example()).unwrap();
            v["profiles"][0][field] = match field {
                "name" => serde_json::json!("invalid\nname"),
                "dailyMinutes" => serde_json::json!(1441),
                "layout" => serde_json::json!("unknown"),
                "revision" => serde_json::json!(0),
                _ => serde_json::json!(["a/b"]),
            };
            let p: Policy = serde_json::from_value(v).unwrap();
            assert!(!p.accepts("desktop", None), "{field}");
        }
    }
}
