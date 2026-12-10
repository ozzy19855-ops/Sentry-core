use serde::{Deserialize, Serialize};
use shared_ipc::{VpnMode, VpnProfileSummary};

use super::vless::RealityProfile;
use super::wgconf::Profile;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum StoredProfile {
    Tunnel(Profile),
    Reality(RealityProfile),
}

impl StoredProfile {
    pub fn name(&self) -> &str {
        match self {
            Self::Tunnel(p) => &p.name,
            Self::Reality(p) => &p.name,
        }
    }

    pub fn mode(&self) -> VpnMode {
        match self {
            Self::Tunnel(_) => VpnMode::Speed,
            Self::Reality(_) => VpnMode::Stealth,
        }
    }

    pub fn protocol(&self) -> &'static str {
        match self {
            Self::Tunnel(p) => p.protocol(),
            Self::Reality(_) => "VLESS + REALITY",
        }
    }

    pub fn endpoint(&self) -> String {
        match self {
            Self::Tunnel(p) => p.peer.endpoint.clone(),
            Self::Reality(p) => p.endpoint(),
        }
    }

    pub fn timezone(&self) -> Option<&str> {
        match self {
            Self::Tunnel(p) => p.timezone.as_deref(),
            Self::Reality(p) => p.timezone.as_deref(),
        }
    }

    pub fn summary(&self) -> VpnProfileSummary {
        let (addresses, source) = match self {
            Self::Tunnel(p) => (p.addresses.clone(), p.source.clone()),
            Self::Reality(p) => (Vec::new(), p.source.clone()),
        };
        VpnProfileSummary {
            name: self.name().to_string(),
            mode: self.mode(),
            protocol: self.protocol().to_string(),
            endpoint: self.endpoint(),
            addresses,
            source,
        }
    }
}
