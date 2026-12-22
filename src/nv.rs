//! NV index support: monotonic counters and an inventory of defined indices.
//!
//! A counter's value never goes down, not even by deleting and recreating the
//! index: the TPM starts a new counter above the highest value any counter on
//! that chip has reached. So a new counter does **not** necessarily start at 1,
//! and callers must record the value `nv counter create` reports instead of
//! assuming one.

use anyhow::{Context, Result};
use log::debug;

use tss_esapi::{
    attributes::{NvIndexAttributes, NvIndexAttributesBuilder},
    constants::{tss::TPM2_NV_INDEX_FIRST, NvIndexType},
    handles::{NvIndexHandle, NvIndexTpmHandle, TpmHandle},
    interface_types::{
        algorithm::HashingAlgorithm,
        resource_handles::{NvAuth, Provision},
        session_handles::AuthSession,
    },
    structures::NvPublic,
    Context as TpmContext,
};

use crate::output::{print_json, Json};
use crate::tpm::{handle_exists, list_handles};

/// Size of a counter's data area, fixed by the TPM 2.0 spec.
const COUNTER_SIZE: usize = 8;

/// Indices `nv counter create` accepts: the platform-manufacturer and owner
/// ranges of the TCG handle registry. The ranges on either side belong to the
/// TPM manufacturer and the TCG (e.g. EK certificates at 0x01C00000+).
const CREATE_RANGE: std::ops::RangeInclusive<u32> = 0x0140_0000..=0x01BF_FFFF;

/// Parse a hex NV index and check that it is one (top byte 0x01).
pub(crate) fn parse_nv_index(s: &str) -> Result<u32> {
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let index = u32::from_str_radix(digits, 16)
        .with_context(|| format!("Invalid NV index '{}': expected hex like 0x01500001", s))?;
    if index >> 24 != 0x01 {
        anyhow::bail!(
            "0x{:08X} is not an NV index (expected 0x01000000..0x01FFFFFF)",
            index
        );
    }
    Ok(index)
}

fn check_create_range(index: u32) -> Result<()> {
    if !CREATE_RANGE.contains(&index) {
        anyhow::bail!(
            "Refusing to create 0x{:08X}: use an index in 0x{:08X}..0x{:08X} \
             (the others are reserved for the TPM manufacturer and the TCG)",
            index,
            CREATE_RANGE.start(),
            CREATE_RANGE.end()
        );
    }
    Ok(())
}

/// Reject an index that is not a readable-as-counter index, naming the reason.
fn check_is_counter(index: u32, attributes: NvIndexAttributes, data_size: usize) -> Result<()> {
    match attributes.index_type() {
        Ok(NvIndexType::Counter) if data_size == COUNTER_SIZE => Ok(()),
        _ => anyhow::bail!("NV index 0x{:08X} exists but is not a counter", index),
    }
}

fn type_name(attributes: NvIndexAttributes) -> &'static str {
    match attributes.index_type() {
        Ok(NvIndexType::Ordinary) => "ordinary",
        Ok(NvIndexType::Counter) => "counter",
        Ok(NvIndexType::Bits) => "bits",
        Ok(NvIndexType::Extend) => "extend",
        Ok(NvIndexType::PinFail) => "pin-fail",
        Ok(NvIndexType::PinPass) => "pin-pass",
        Err(_) => "unknown",
    }
}

/// Owner-written, readable by anyone who can open the TPM, and exempt from
/// dictionary-attack lockout so that a locked-out TPM can still be checked.
fn counter_attributes() -> Result<NvIndexAttributes> {
    NvIndexAttributesBuilder::new()
        .with_nv_index_type(NvIndexType::Counter)
        .with_owner_write(true)
        .with_owner_read(true)
        .with_auth_read(true)
        .with_no_da(true)
        .build()
        .context("Failed to build NV counter attributes")
}

/// Load an index, failing cleanly when it is absent (see `handle_exists`).
fn load_index(context: &mut TpmContext, index: u32) -> Result<(NvIndexHandle, NvPublic)> {
    if !handle_exists(context, index)? {
        anyhow::bail!("No NV index found at 0x{:08X}", index);
    }
    let tpm_handle = NvIndexTpmHandle::new(index).context("Invalid NV index")?;
    let handle: NvIndexHandle = context
        .tr_from_tpm_public(TpmHandle::NvIndex(tpm_handle))
        .context("Failed to load NV index")?
        .into();
    let (public, _name) = context
        .nv_read_public(handle)
        .context("Failed to read NV index public area")?;
    Ok((handle, public))
}

fn load_counter(
    context: &mut TpmContext,
    index: u32,
) -> Result<(NvIndexHandle, NvIndexAttributes)> {
    let (handle, public) = load_index(context, index)?;
    check_is_counter(index, public.attributes(), public.data_size())?;
    Ok((handle, public.attributes()))
}

fn increment(
    context: &mut TpmContext,
    handle: NvIndexHandle,
    attributes: NvIndexAttributes,
) -> Result<()> {
    let auth = if attributes.owner_write() {
        NvAuth::Owner
    } else if attributes.auth_write() && attributes.no_da() {
        NvAuth::NvIndex(handle)
    } else {
        anyhow::bail!(
            "Counter does not allow an increment without a password, policy or platform auth"
        );
    };
    context
        .execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.nv_increment(auth, handle)
        })
        .context("Failed to increment NV counter")
}

/// Pick how to authorize a read, or say why this tool cannot read the counter.
///
/// This tool only ever sends an empty index password. That is a wrong guess on
/// a password-protected index, and unless the index is exempt (`no_da`) enough
/// wrong guesses lock the whole TPM, so there it is never tried.
fn read_auth(handle: NvIndexHandle, attributes: NvIndexAttributes) -> Result<NvAuth> {
    if attributes.read_locked() {
        anyhow::bail!("Counter is read-locked until the TPM is next reset");
    }
    if attributes.auth_read() && attributes.no_da() {
        Ok(NvAuth::NvIndex(handle))
    } else if attributes.owner_read() {
        Ok(NvAuth::Owner)
    } else {
        anyhow::bail!("Counter does not allow a read without a password, policy or platform auth")
    }
}

fn read(
    context: &mut TpmContext,
    handle: NvIndexHandle,
    attributes: NvIndexAttributes,
) -> Result<u64> {
    let auth = read_auth(handle, attributes)?;
    let data = context
        .execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.nv_read(auth, handle, COUNTER_SIZE as u16, 0)
        })
        .context("Failed to read NV counter")?;
    let bytes: [u8; COUNTER_SIZE] = data
        .value()
        .try_into()
        .context("TPM returned an NV counter of unexpected size")?;
    Ok(u64::from_be_bytes(bytes))
}

/// Define a counter and give it its first value, returned to the caller.
///
/// A counter cannot be read until it has been incremented once, so this does
/// both. If the second half fails, the index is removed again.
pub(crate) fn counter_create(context: &mut TpmContext, index: u32) -> Result<u64> {
    check_create_range(index)?;
    if handle_exists(context, index)? {
        anyhow::bail!("NV index 0x{:08X} is already defined", index);
    }

    let attributes = counter_attributes()?;
    let public = NvPublic::builder()
        .with_nv_index(NvIndexTpmHandle::new(index).context("Invalid NV index")?)
        .with_index_name_algorithm(HashingAlgorithm::Sha256)
        .with_index_attributes(attributes)
        .with_data_area_size(COUNTER_SIZE)
        .build()
        .context("Failed to build NV counter public area")?;

    let handle = context
        .execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.nv_define_space(Provision::Owner, None, public)
        })
        .context("Failed to define NV counter")?;

    let first_value =
        increment(context, handle, attributes).and_then(|()| read(context, handle, attributes));
    match first_value {
        Ok(value) => Ok(value),
        Err(error) => match undefine(context, handle) {
            Ok(()) => Err(error.context("NV counter setup failed; index removed again")),
            Err(cleanup) => Err(error.context(format!(
                "NV counter setup failed and 0x{:08X} could not be removed ({:#})",
                index, cleanup
            ))),
        },
    }
}

pub(crate) fn counter_read(context: &mut TpmContext, index: u32) -> Result<u64> {
    let (handle, attributes) = load_counter(context, index)?;
    if !attributes.written() {
        anyhow::bail!(
            "Counter 0x{:08X} has no value yet: it was defined but never incremented",
            index
        );
    }
    read(context, handle, attributes)
}

/// Increment a counter and return its new value.
///
/// An increment cannot be undone, so a counter whose new value could not be
/// reported is refused up front, and a later read failure says that the
/// increment happened: a caller that retried would count twice.
pub(crate) fn counter_increment(context: &mut TpmContext, index: u32) -> Result<u64> {
    let (handle, attributes) = load_counter(context, index)?;
    // Attributes alone do not prove a read will work (the index may have a
    // password), so do a real one. A counter that was never incremented cannot
    // be read at all, so there is no way to check it first.
    if !attributes.written() {
        anyhow::bail!(
            "Refusing to increment 0x{:08X}: it has no value yet, so it cannot be checked \
             first. Use a counter made by `nv counter create`",
            index
        );
    }
    read(context, handle, attributes).with_context(|| {
        format!(
            "Refusing to increment 0x{:08X}: its value cannot be read",
            index
        )
    })?;
    increment(context, handle, attributes).context(
        "Increment not confirmed. If the connection to the TPM was lost it may still have \
         counted: read the counter before retrying",
    )?;
    read(context, handle, attributes).with_context(|| {
        format!(
            "Counter 0x{:08X} WAS incremented, but its new value could not be read; do not retry",
            index
        )
    })
}

fn undefine(context: &mut TpmContext, handle: NvIndexHandle) -> Result<()> {
    context
        .execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.nv_undefine_space(Provision::Owner, handle)
        })
        .context("Failed to remove NV index")
}

/// Remove a counter. Internal to the test suite: there is deliberately no CLI
/// command that deletes an anti-rollback counter.
pub(crate) fn counter_delete(context: &mut TpmContext, index: u32) -> Result<()> {
    let (handle, _) = load_counter(context, index)?;
    undefine(context, handle)
}

pub(crate) struct NvEntry {
    pub index: u32,
    pub kind: &'static str,
    pub size: usize,
    pub written: bool,
    pub note: String,
}

fn reserved_note(index: u32) -> &'static str {
    match index {
        0x0100_0000..=0x013F_FFFF => "TPM manufacturer range",
        0x01C0_0000..=0x01C0_7FFF => "TCG range (EK certificates)",
        crate::test::NV_TEST_INDEX => "reserved for `tpm-ops test --nv-counter`",
        _ => "",
    }
}

/// Describe every NV index. One that cannot be read is listed with a note
/// rather than failing the whole inventory.
pub(crate) fn nv_entries(context: &mut TpmContext) -> Result<Vec<NvEntry>> {
    let mut entries = Vec::new();
    for index in list_handles(context, TPM2_NV_INDEX_FIRST)? {
        entries.push(match load_index(context, index) {
            Ok((_, public)) => NvEntry {
                index,
                kind: type_name(public.attributes()),
                size: public.data_size(),
                written: public.attributes().written(),
                note: reserved_note(index).to_string(),
            },
            Err(error) => NvEntry {
                index,
                kind: "unknown",
                size: 0,
                written: false,
                note: format!("inaccessible: {:#}", error),
            },
        });
    }
    Ok(entries)
}

pub(crate) fn cmd_nv_list(context: &mut TpmContext, json: bool) -> Result<()> {
    debug!("Enumerating NV indices...");
    let entries = nv_entries(context)?;

    if json {
        let indices = entries
            .iter()
            .map(|e| {
                Json::Object(vec![
                    ("index", Json::Str(format!("0x{:08x}", e.index))),
                    ("type", Json::Str(e.kind.to_string())),
                    ("size", Json::UInt(e.size as u64)),
                    ("written", Json::Bool(e.written)),
                    ("note", Json::Str(e.note.clone())),
                ])
            })
            .collect();
        print_json(
            "tpm-ops.nv-list.v1",
            vec![
                ("count", Json::UInt(entries.len() as u64)),
                ("indices", Json::Array(indices)),
            ],
        );
        return Ok(());
    }

    if entries.is_empty() {
        println!("No NV indices defined.");
        return Ok(());
    }
    println!(
        "  {:<12} {:<9} {:>5}  {:<8} NOTE",
        "INDEX", "TYPE", "SIZE", "WRITTEN"
    );
    for e in &entries {
        let line = format!(
            "  0x{:08X}   {:<9} {:>5}  {:<8} {}",
            e.index,
            e.kind,
            e.size,
            if e.written { "yes" } else { "no" },
            e.note
        );
        println!("{}", line.trim_end());
    }
    println!("\n{} NV index(es) found.", entries.len());
    Ok(())
}

fn print_counter(schema: &'static str, index: u32, value: u64, message: &str, json: bool) {
    if json {
        print_json(
            schema,
            vec![
                ("index", Json::Str(format!("0x{:08x}", index))),
                ("value", Json::UInt(value)),
            ],
        );
    } else {
        println!("{} 0x{:08X}", message, index);
        println!("  Value: {}", value);
    }
}

pub(crate) fn cmd_counter_create(
    context: &mut TpmContext,
    index_str: &str,
    json: bool,
) -> Result<()> {
    let index = parse_nv_index(index_str)?;
    let value = counter_create(context, index)?;
    print_counter(
        "tpm-ops.nv-counter-create.v1",
        index,
        value,
        "Created NV counter",
        json,
    );
    if !json {
        println!(
            "  NOTE: record this start value. It is not always 1: a new counter starts above \
             the highest value any counter on this TPM has reached."
        );
    }
    Ok(())
}

pub(crate) fn cmd_counter_read(
    context: &mut TpmContext,
    index_str: &str,
    json: bool,
) -> Result<()> {
    let index = parse_nv_index(index_str)?;
    let value = counter_read(context, index)?;
    print_counter(
        "tpm-ops.nv-counter-read.v1",
        index,
        value,
        "NV counter",
        json,
    );
    Ok(())
}

pub(crate) fn cmd_counter_increment(
    context: &mut TpmContext,
    index_str: &str,
    json: bool,
) -> Result<()> {
    let index = parse_nv_index(index_str)?;
    let value = counter_increment(context, index)?;
    print_counter(
        "tpm-ops.nv-counter-increment.v1",
        index,
        value,
        "Incremented NV counter",
        json,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nv_index_parsing_rejects_other_handle_types() {
        assert_eq!(parse_nv_index("0x01500001").unwrap(), 0x0150_0001);
        assert_eq!(parse_nv_index("1500001").unwrap(), 0x0150_0001);
        assert!(parse_nv_index("0x81000001").is_err());
        assert!(parse_nv_index("0x00000001").is_err());
        assert!(parse_nv_index("counter").is_err());
    }

    #[test]
    fn create_range_excludes_manufacturer_and_tcg_indices() {
        assert!(check_create_range(0x013F_FFFF).is_err());
        assert!(check_create_range(0x0140_0000).is_ok());
        assert!(check_create_range(0x0150_0001).is_ok());
        assert!(check_create_range(0x01BF_FFFF).is_ok());
        assert!(check_create_range(0x01C0_0002).is_err());
    }

    #[test]
    fn only_eight_byte_counter_indices_are_counters() {
        let counter = counter_attributes().unwrap();
        assert!(check_is_counter(0x0150_0001, counter, 8).is_ok());
        assert!(check_is_counter(0x0150_0001, counter, 4).is_err());

        let ordinary = NvIndexAttributesBuilder::new()
            .with_nv_index_type(NvIndexType::Ordinary)
            .with_owner_write(true)
            .with_owner_read(true)
            .build()
            .unwrap();
        assert!(check_is_counter(0x0150_0001, ordinary, 8).is_err());
    }

    #[test]
    fn unreadable_counters_are_refused_before_an_increment() {
        let handle = NvIndexHandle::from(0x0150_0001);
        let build = |auth: bool, no_da: bool, owner: bool, locked: bool| {
            NvIndexAttributesBuilder::new()
                .with_nv_index_type(NvIndexType::Counter)
                .with_owner_write(true)
                .with_policy_read(true)
                .with_auth_read(auth)
                .with_no_da(no_da)
                .with_owner_read(owner)
                .with_read_locked(locked)
                .build()
                .unwrap()
        };
        assert!(matches!(
            read_auth(handle, build(true, true, true, false)),
            Ok(NvAuth::NvIndex(_))
        ));
        assert!(matches!(
            read_auth(handle, build(false, true, true, false)),
            Ok(NvAuth::Owner)
        ));
        // Without no_da a wrong index password counts towards TPM lockout.
        assert!(matches!(
            read_auth(handle, build(true, false, true, false)),
            Ok(NvAuth::Owner)
        ));
        assert!(read_auth(handle, build(true, false, false, false)).is_err());
        assert!(read_auth(handle, build(false, true, false, false)).is_err());
        assert!(read_auth(handle, build(true, true, true, true)).is_err());
    }
}
