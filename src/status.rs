//! `status`: one read-only health report, so a health unit or dashboard needs a
//! single invocation instead of separate `version`/`selftest`/`info`/`pcr` calls.

use anyhow::{Context, Result};

use tss_esapi::{
    constants::{tss::TPM2_PERSISTENT_FIRST, CapabilityType, PropertyTag},
    structures::CapabilityData,
    Context as TpmContext,
};

use crate::commands::{read_identity, read_pcr_digests, GIT_HASH, VERSION};
use crate::nv::nv_entries;
use crate::output::{print_json, Json};
use crate::tpm::{list_handles, PERSISTENT_SRK_HANDLE};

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

pub(crate) fn cmd_status(context: &mut TpmContext, json: bool) -> Result<()> {
    // A failed self-test is a finding to report, not a reason to stop.
    let selftest_error = context.self_test(false).err();
    let selftest_passed = selftest_error.is_none();

    let identity = read_identity(context)?;
    let state = PermanentState::from_bits(required_property(context, PropertyTag::Permanent)?);
    let auth_failures = required_property(context, PropertyTag::LockoutCounter)?;
    let max_auth_failures = required_property(context, PropertyTag::MaxAuthFail)?;
    let persistent = list_handles(context, TPM2_PERSISTENT_FIRST)?;
    let nv = nv_entries(context)?;
    let counters = nv.iter().filter(|e| e.kind == "counter").count();
    let counters_available = live_property(context, PropertyTag::NvCountersAvail)?;

    let mut pcrs = Vec::new();
    for index in STATUS_PCRS {
        let digests = read_pcr_digests(context, index, "sha256")?;
        let digest = digests
            .first()
            .ok_or_else(|| anyhow::anyhow!("TPM returned no value for PCR {}", index))?;
        pcrs.push((index, hex::encode(digest)));
    }

    let healthy = selftest_passed && !state.in_lockout;
    let srk_present = persistent.contains(&PERSISTENT_SRK_HANDLE);

    if json {
        let hex_list = |values: &mut dyn Iterator<Item = u32>| {
            Json::Array(
                values
                    .map(|v| Json::Str(format!("0x{:08x}", v)))
                    .collect::<Vec<_>>(),
            )
        };
        let mut nv_fields = vec![
            ("indices", hex_list(&mut nv.iter().map(|e| e.index))),
            ("counters", Json::UInt(counters as u64)),
        ];
        // Omitted rather than faked when a TPM does not report it.
        if let Some(available) = counters_available {
            nv_fields.push(("counters_available", Json::UInt(available.into())));
        }
        print_json(
            "tpm-ops.status.v1",
            vec![
                ("healthy", Json::Bool(healthy)),
                ("selftest_passed", Json::Bool(selftest_passed)),
                ("version", Json::Str(VERSION.to_string())),
                ("git_hash", Json::Str(GIT_HASH.to_string())),
                ("manufacturer", Json::Str(identity.manufacturer)),
                ("vendor", Json::Str(identity.vendor)),
                ("firmware", Json::Str(identity.firmware.unwrap_or_default())),
                (
                    "spec_revision",
                    Json::Str(identity.spec_revision.unwrap_or_default()),
                ),
                (
                    "lockout",
                    Json::Object(vec![
                        ("active", Json::Bool(state.in_lockout)),
                        ("auth_failures", Json::UInt(auth_failures.into())),
                        ("max_auth_failures", Json::UInt(max_auth_failures.into())),
                    ]),
                ),
                (
                    "auth_set",
                    Json::Object(vec![
                        ("owner", Json::Bool(state.owner_auth_set)),
                        ("endorsement", Json::Bool(state.endorsement_auth_set)),
                        ("lockout", Json::Bool(state.lockout_auth_set)),
                    ]),
                ),
                ("srk_present", Json::Bool(srk_present)),
                (
                    "persistent_handles",
                    hex_list(&mut persistent.iter().copied()),
                ),
                ("nv", Json::Object(nv_fields)),
                (
                    "pcrs",
                    Json::Array(
                        pcrs.into_iter()
                            .map(|(index, value)| {
                                Json::Object(vec![
                                    ("index", Json::UInt(index.into())),
                                    ("sha256", Json::Str(value)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ],
        );
    } else {
        let yes_no = |b: bool| if b { "yes" } else { "no" };
        println!(
            "TPM status: {}",
            if healthy { "HEALTHY" } else { "UNHEALTHY" }
        );
        println!("  tpm-ops:     {} ({})", VERSION, GIT_HASH);
        println!(
            "  TPM:         {} {}, firmware {}, spec {}",
            identity.manufacturer,
            identity.vendor,
            identity.firmware.as_deref().unwrap_or("unknown"),
            identity.spec_revision.as_deref().unwrap_or("unknown")
        );
        match &selftest_error {
            None => println!("  Self-test:   passed"),
            Some(error) => println!("  Self-test:   FAILED ({})", error),
        }
        println!(
            "  Lockout:     {} ({} of {} auth failures)",
            if state.in_lockout { "ACTIVE" } else { "no" },
            auth_failures,
            max_auth_failures
        );
        println!(
            "  Auth set:    owner {}, endorsement {}, lockout {}",
            yes_no(state.owner_auth_set),
            yes_no(state.endorsement_auth_set),
            yes_no(state.lockout_auth_set)
        );
        println!(
            "  Keys:        {} persistent (SRK {})",
            persistent.len(),
            if srk_present { "present" } else { "absent" }
        );
        print!(
            "  NV:          {} index(es), {} counter(s)",
            nv.len(),
            counters
        );
        match counters_available {
            Some(available) => println!(", room for {} more counter(s)", available),
            None => println!(),
        }
        for (index, value) in &pcrs {
            println!("  PCR {}:       {}", index, value);
        }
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
}
