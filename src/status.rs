//! `status`: one read-only health report, so a health unit or dashboard needs a
//! single invocation instead of separate `version`/`selftest`/`info`/`pcr` calls.

use anyhow::{Context, Result};

use tss_esapi::{
    constants::{tss::TPM2_PERSISTENT_FIRST, CapabilityType, PropertyTag},
    interface_types::algorithm::HashingAlgorithm,
    structures::CapabilityData,
    Context as TpmContext,
};

use crate::commands::{read_identity, read_pcr_digests, TpmIdentity, GIT_HASH, VERSION};
use crate::nv::nv_entries;
use crate::output::{print_json, Json};
use crate::tpm::{allocated_hash_algorithms, list_handles, PERSISTENT_SRK_HANDLE};

/// PCRs reported by `status`: firmware, firmware config, secure-boot state.
const STATUS_PCRS: [u8; 3] = [0, 1, 7];

/// The `TPMA_PERMANENT` bits `status` reports.
#[derive(Debug, PartialEq, Eq)]
struct PermanentState {
    owner_auth_set: bool,
    endorsement_auth_set: bool,
    lockout_auth_set: bool,
    in_lockout: bool,
}

impl PermanentState {
    fn from_bits(bits: u32) -> Self {
        let bit = |n: u32| bits & (1 << n) != 0;
        Self {
            owner_auth_set: bit(0),
            endorsement_auth_set: bit(1),
            lockout_auth_set: bit(2),
            in_lockout: bit(9),
        }
    }
}

/// Read a property from the TPM now. `Context::get_tpm_property` caches values
/// for the life of the context, which is wrong for ones that change.
fn live_property(context: &mut TpmContext, tag: PropertyTag) -> Result<Option<u32>> {
    let (data, _more) = context
        .get_capability(CapabilityType::TpmProperties, tag.into(), 1)
        .with_context(|| format!("Failed to read TPM property {:?}", tag))?;
    let CapabilityData::TpmProperties(properties) = data else {
        anyhow::bail!("TPM returned an unexpected capability type");
    };
    Ok(properties
        .into_iter()
        .find(|p| p.property() == tag)
        .map(|p| p.value()))
}

fn required_property(context: &mut TpmContext, tag: PropertyTag) -> Result<u32> {
    live_property(context, tag)?
        .ok_or_else(|| anyhow::anyhow!("TPM did not report property {:?}", tag))
}

struct Lockout {
    state: PermanentState,
    auth_failures: u32,
    max_auth_failures: u32,
}

fn read_lockout(context: &mut TpmContext) -> Result<Lockout> {
    Ok(Lockout {
        state: PermanentState::from_bits(required_property(context, PropertyTag::Permanent)?),
        auth_failures: required_property(context, PropertyTag::LockoutCounter)?,
        max_auth_failures: required_property(context, PropertyTag::MaxAuthFail)?,
    })
}

struct NvSummary {
    indices: Vec<u32>,
    counters: usize,
    counters_available: Option<u32>,
}

fn read_nv(context: &mut TpmContext) -> Result<NvSummary> {
    let entries = nv_entries(context)?;
    Ok(NvSummary {
        indices: entries.iter().map(|e| e.index).collect(),
        counters: entries.iter().filter(|e| e.kind == "counter").count(),
        counters_available: live_property(context, PropertyTag::NvCountersAvail)?,
    })
}

/// `None` if this TPM has no SHA-256 bank, which is a valid configuration.
fn read_pcrs(context: &mut TpmContext) -> Result<Option<Vec<(u8, String)>>> {
    if !allocated_hash_algorithms(context)?.contains(&HashingAlgorithm::Sha256) {
        return Ok(None);
    }
    STATUS_PCRS
        .iter()
        .map(|&index| {
            let digests = read_pcr_digests(context, index, "sha256")?;
            let digest = digests
                .first()
                .ok_or_else(|| anyhow::anyhow!("TPM returned no value for PCR {}", index))?;
            Ok((index, hex::encode(digest)))
        })
        .collect::<Result<_>>()
        .map(Some)
}

/// A TPM that failed its self-test refuses most commands, so what it will not
/// answer is left out of the report. On a working TPM the same error is real.
fn available<T>(selftest_passed: bool, section: Result<T>) -> Result<Option<T>> {
    match section {
        Ok(value) => Ok(Some(value)),
        Err(_) if !selftest_passed => Ok(None),
        Err(error) => Err(error),
    }
}

struct Report {
    selftest_error: Option<String>,
    identity: Option<TpmIdentity>,
    lockout: Option<Lockout>,
    persistent: Option<Vec<u32>>,
    nv: Option<NvSummary>,
    pcrs: Option<Vec<(u8, String)>>,
}

impl Report {
    fn collect(context: &mut TpmContext) -> Result<Self> {
        let selftest_error = context.self_test(false).err().map(|e| e.to_string());
        let ok = selftest_error.is_none();
        Ok(Self {
            identity: available(ok, read_identity(context))?,
            lockout: available(ok, read_lockout(context))?,
            persistent: available(ok, list_handles(context, TPM2_PERSISTENT_FIRST))?,
            nv: available(ok, read_nv(context))?,
            pcrs: available(ok, read_pcrs(context))?.flatten(),
            selftest_error,
        })
    }

    fn healthy(&self) -> bool {
        self.selftest_error.is_none() && self.lockout.as_ref().is_some_and(|l| !l.state.in_lockout)
    }

    fn print_json(self) {
        let hex_list = |values: &[u32]| {
            Json::Array(
                values
                    .iter()
                    .map(|v| Json::Str(format!("0x{:08x}", v)))
                    .collect(),
            )
        };
        let mut fields = vec![
            ("healthy", Json::Bool(self.healthy())),
            ("selftest_passed", Json::Bool(self.selftest_error.is_none())),
        ];
        if let Some(error) = self.selftest_error {
            fields.push(("selftest_error", Json::Str(error)));
        }
        fields.push(("version", Json::Str(VERSION.to_string())));
        fields.push(("git_hash", Json::Str(GIT_HASH.to_string())));
        if let Some(id) = self.identity {
            fields.push(("manufacturer", Json::Str(id.manufacturer)));
            fields.push(("vendor", Json::Str(id.vendor)));
            fields.push(("firmware", Json::Str(id.firmware.unwrap_or_default())));
            fields.push((
                "spec_revision",
                Json::Str(id.spec_revision.unwrap_or_default()),
            ));
        }
        if let Some(l) = self.lockout {
            fields.push((
                "lockout",
                Json::Object(vec![
                    ("active", Json::Bool(l.state.in_lockout)),
                    ("auth_failures", Json::UInt(l.auth_failures.into())),
                    ("max_auth_failures", Json::UInt(l.max_auth_failures.into())),
                ]),
            ));
            fields.push((
                "auth_set",
                Json::Object(vec![
                    ("owner", Json::Bool(l.state.owner_auth_set)),
                    ("endorsement", Json::Bool(l.state.endorsement_auth_set)),
                    ("lockout", Json::Bool(l.state.lockout_auth_set)),
                ]),
            ));
        }
        if let Some(handles) = self.persistent {
            fields.push((
                "srk_present",
                Json::Bool(handles.contains(&PERSISTENT_SRK_HANDLE)),
            ));
            fields.push(("persistent_handles", hex_list(&handles)));
        }
        if let Some(nv) = self.nv {
            let mut nv_fields = vec![
                ("indices", hex_list(&nv.indices)),
                ("counters", Json::UInt(nv.counters as u64)),
            ];
            if let Some(room) = nv.counters_available {
                nv_fields.push(("counters_available", Json::UInt(room.into())));
            }
            fields.push(("nv", Json::Object(nv_fields)));
        }
        if let Some(pcrs) = self.pcrs {
            let pcrs = pcrs
                .into_iter()
                .map(|(index, value)| {
                    Json::Object(vec![
                        ("index", Json::UInt(index.into())),
                        ("sha256", Json::Str(value)),
                    ])
                })
                .collect();
            fields.push(("pcrs", Json::Array(pcrs)));
        }
        print_json("tpm-ops.status.v1", fields);
    }

    fn print_human(&self) {
        let yes_no = |b: bool| if b { "yes" } else { "no" };
        println!(
            "TPM status: {}",
            if self.healthy() {
                "HEALTHY"
            } else {
                "UNHEALTHY"
            }
        );
        println!("  tpm-ops:     {} ({})", VERSION, GIT_HASH);
        match &self.identity {
            Some(id) => println!(
                "  TPM:         {} {}, firmware {}, spec {}",
                id.manufacturer,
                id.vendor,
                id.firmware.as_deref().unwrap_or("unknown"),
                id.spec_revision.as_deref().unwrap_or("unknown")
            ),
            None => println!("  TPM:         unavailable"),
        }
        match &self.selftest_error {
            None => println!("  Self-test:   passed"),
            Some(error) => println!("  Self-test:   FAILED ({})", error),
        }
        match &self.lockout {
            Some(l) => {
                println!(
                    "  Lockout:     {} ({} of {} auth failures)",
                    if l.state.in_lockout { "ACTIVE" } else { "no" },
                    l.auth_failures,
                    l.max_auth_failures
                );
                println!(
                    "  Auth set:    owner {}, endorsement {}, lockout {}",
                    yes_no(l.state.owner_auth_set),
                    yes_no(l.state.endorsement_auth_set),
                    yes_no(l.state.lockout_auth_set)
                );
            }
            None => println!("  Lockout:     unavailable"),
        }
        match &self.persistent {
            Some(handles) => println!(
                "  Keys:        {} persistent (SRK {})",
                handles.len(),
                if handles.contains(&PERSISTENT_SRK_HANDLE) {
                    "present"
                } else {
                    "absent"
                }
            ),
            None => println!("  Keys:        unavailable"),
        }
        match &self.nv {
            Some(nv) => {
                print!(
                    "  NV:          {} index(es), {} counter(s)",
                    nv.indices.len(),
                    nv.counters
                );
                match nv.counters_available {
                    Some(room) => println!(", room for {} more counter(s)", room),
                    None => println!(),
                }
            }
            None => println!("  NV:          unavailable"),
        }
        match &self.pcrs {
            Some(pcrs) => {
                for (index, value) in pcrs {
                    println!("  PCR {}:       {}", index, value);
                }
            }
            None => println!("  PCRs:        unavailable"),
        }
    }
}

pub(crate) fn cmd_status(context: &mut TpmContext, json: bool) -> Result<()> {
    let report = Report::collect(context)?;
    let healthy = report.healthy();
    if json {
        report.print_json();
    } else {
        report.print_human();
    }

    // The report above already says what is wrong. Returning `Err` would make
    // main print a second JSON object, so the exit code alone carries it.
    if !healthy {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_bits_decode_to_the_spec_positions() {
        let none = PermanentState::from_bits(0);
        assert!(!none.owner_auth_set && !none.in_lockout);
        // tpmGeneratedEPS (bit 10) and disableClear (bit 8) are not reported.
        assert_eq!(PermanentState::from_bits(0x500), none);
        assert!(PermanentState::from_bits(1 << 0).owner_auth_set);
        assert!(PermanentState::from_bits(1 << 1).endorsement_auth_set);
        assert!(PermanentState::from_bits(1 << 2).lockout_auth_set);
        assert!(PermanentState::from_bits(1 << 9).in_lockout);
    }

    #[test]
    fn missing_sections_are_tolerated_only_after_a_failed_selftest() {
        let failed = || Err::<u8, _>(anyhow::anyhow!("refused"));
        assert!(available(true, failed()).is_err());
        assert_eq!(available(false, failed()).unwrap(), None);
        assert_eq!(available(false, Ok(1)).unwrap(), Some(1));
    }
}
