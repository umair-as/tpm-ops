//! PKCS#10 certificate signing requests for TPM-resident keys.
//!
//! The request carries only the subject and the public key. It asks for no
//! extensions: what a certificate may be used for is the CA's decision.

use anyhow::{Context, Result};

use tss_esapi::{
    handles::KeyHandle, interface_types::ecc::EccCurve, structures::Public, Context as TpmContext,
};

use crate::keys::public_key_spki_der;
use crate::output::{print_json, Json};
use crate::pem::{der_bit_string, der_integer, der_sequence, der_tlv, der_to_pem};
use crate::sign::sign_bytes_with_persistent_key;
use crate::tpm::{parse_handle, persistent_to_esys};

const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_ORGANIZATION: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x0A];
/// AlgorithmIdentifier content for ecdsa-with-SHA256 (no parameters, RFC 5758).
const ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
/// AlgorithmIdentifier content for sha256WithRSAEncryption (NULL parameters, RFC 4055).
const RSA_WITH_SHA256: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
];
/// ub-common-name and ub-organization-name (RFC 5280, appendix A.1).
const MAX_NAME_CHARS: usize = 64;

fn check_name(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        anyhow::bail!("{} must not be empty", field);
    }
    if value.chars().count() > MAX_NAME_CHARS {
        anyhow::bail!("{} is longer than {} characters", field, MAX_NAME_CHARS);
    }
    if value.chars().any(char::is_control) {
        anyhow::bail!("{} must not contain control characters", field);
    }
    Ok(())
}

/// Encode the subject as a DER Name: O (if given), then CN.
fn subject_der(common_name: &str, organization: Option<&str>) -> Result<Vec<u8>> {
    let mut rdns = Vec::new();
    let mut push = |oid: &[u8], value: &str| {
        let mut attribute = oid.to_vec();
        attribute.extend_from_slice(&der_tlv(0x0C, value.as_bytes())); // UTF8String
        rdns.extend_from_slice(&der_tlv(0x31, &der_sequence(&attribute)));
    };
    if let Some(organization) = organization {
        check_name("Organization", organization)?;
        push(OID_ORGANIZATION, organization);
    }
    check_name("Common name", common_name)?;
    push(OID_COMMON_NAME, common_name);
    Ok(der_sequence(&rdns))
}

/// CertificationRequestInfo: version 0, subject, public key, no attributes.
fn request_info_der(subject: &[u8], spki: &[u8]) -> Vec<u8> {
    let mut info = der_integer(&[0]);
    info.extend_from_slice(subject);
    info.extend_from_slice(spki);
    info.extend_from_slice(&der_tlv(0xA0, &[]));
    der_sequence(&info)
}

/// Join the signed part, the algorithm and the signature. ECC signatures arrive
/// as R||S and are re-encoded as the DER SEQUENCE X.509 expects.
fn request_der(info: &[u8], is_ecc: bool, signature: &[u8]) -> Vec<u8> {
    let (algorithm, signature) = if is_ecc {
        let (r, s) = signature.split_at(signature.len() / 2);
        let mut pair = der_integer(r);
        pair.extend_from_slice(&der_integer(s));
        (ECDSA_WITH_SHA256, der_sequence(&pair))
    } else {
        (RSA_WITH_SHA256, signature.to_vec())
    };
    let mut request = info.to_vec();
    request.extend_from_slice(&der_sequence(algorithm));
    request.extend_from_slice(&der_bit_string(&signature));
    der_sequence(&request)
}

/// Build a PEM certificate signing request, signed inside the TPM.
pub(crate) fn create_csr(
    context: &mut TpmContext,
    handle_str: &str,
    common_name: &str,
    organization: Option<&str>,
    policy_pcrs: Option<&str>,
) -> Result<String> {
    let subject = subject_der(common_name, organization)?;
    let handle_val = parse_handle(handle_str)?;
    let key_handle = KeyHandle::from(persistent_to_esys(context, handle_val)?);
    let (public, _, _) = context
        .read_public(key_handle)
        .context("Failed to read public area")?;

    let attributes = public.object_attributes();
    if !attributes.sign_encrypt() || attributes.decrypt() {
        anyhow::bail!(
            "Key 0x{:08X} is not a signing key, so it cannot sign a certificate request",
            handle_val
        );
    }
    if let Public::Ecc { parameters, .. } = &public {
        if parameters.ecc_curve() != EccCurve::NistP256 {
            anyhow::bail!(
                "Certificate requests support ECC P-256 only; key 0x{:08X} uses {:?}",
                handle_val,
                parameters.ecc_curve()
            );
        }
    }

    let info = request_info_der(&subject, &public_key_spki_der(&public)?);
    let (is_ecc, _, signature) =
        sign_bytes_with_persistent_key(context, &info, handle_str, policy_pcrs)?;
    Ok(der_to_pem(
        &request_der(&info, is_ecc, &signature),
        "CERTIFICATE REQUEST",
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_key_csr(
    context: &mut TpmContext,
    handle_str: &str,
    common_name: &str,
    organization: Option<&str>,
    policy_pcrs: Option<&str>,
    out: Option<&str>,
    json: bool,
) -> Result<()> {
    let pem = create_csr(context, handle_str, common_name, organization, policy_pcrs)?;

    if let Some(path) = out {
        std::fs::write(path, format!("{}\n", pem))
            .with_context(|| format!("Failed to write certificate request to {}", path))?;
    }

    if json {
        let mut fields = vec![
            (
                "handle",
                Json::Str(format!("0x{:08x}", parse_handle(handle_str)?)),
            ),
            ("common_name", Json::Str(common_name.to_string())),
        ];
        if let Some(organization) = organization {
            fields.push(("organization", Json::Str(organization.to_string())));
        }
        if let Some(path) = out {
            fields.push(("out", Json::Str(path.to_string())));
        }
        fields.push(("csr", Json::Str(pem)));
        print_json("tpm-ops.key-csr.v1", fields);
    } else if let Some(path) = out {
        println!("Certificate request written to {} [OK]", path);
    } else {
        println!("{}", pem);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_puts_organization_before_common_name() {
        assert_eq!(
            subject_der("gw", Some("X")).unwrap(),
            [
                &[0x30, 0x19][..],
                &[0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x01, b'X'],
                &[0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x02, b'g', b'w'],
            ]
            .concat()
        );
    }

    #[test]
    fn invalid_names_are_rejected() {
        for name in ["", "  ", "a\nb", "a\0b", &"x".repeat(65)] {
            assert!(subject_der(name, None).is_err(), "accepted {:?}", name);
            assert!(subject_der("ok", Some(name)).is_err());
        }
        assert!(subject_der(&"ü".repeat(64), None).is_ok());
    }

    #[test]
    fn ecc_signature_is_reencoded_as_minimal_der_integers() {
        // R has leading zeros to drop, S needs one added to stay positive.
        let request = request_der(&[0x30, 0x00], true, &[0x00, 0x01, 0x80, 0x02]);
        let signature = [0x30, 0x08, 0x02, 0x01, 0x01, 0x02, 0x03, 0x00, 0x80, 0x02];
        assert!(request.ends_with(&signature));
        assert_eq!(request[request.len() - 13..][..3], [0x03, 0x0B, 0x00]);
    }
}
