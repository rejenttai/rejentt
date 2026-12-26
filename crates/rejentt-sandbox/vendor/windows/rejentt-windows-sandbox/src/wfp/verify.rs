// Rejentt live WFP readback for the adapted Codex sandbox installer.
//
// This verifies the owned committed filter objects, not arbitrary machine
// firewall policy, and does not grant execution or prove a lifetime lease.
use super::{
    Engine, FilterSpec, PROVIDER_KEY, SUBLAYER_KEY, SUBLAYER_WEIGHT, UserMatchCondition,
    build_conditions, ensure_success, visit_filter_policy,
};
use anyhow::{Context, Result, ensure};
use std::{io, ptr, slice};
use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform as wfp;
use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorLength,
    IsValidSecurityDescriptor,
};
use windows_sys::core::GUID;

/// BFE allocates the returned object and its nested pointers. Keep that
/// allocation alive until every field has been inspected, including failures.
struct EngineObject<T>(*mut T);

impl<T> EngineObject<T> {
    fn new() -> Self {
        Self(ptr::null_mut())
    }

    fn get(&self) -> Result<&T> {
        // SAFETY: returned by the matching successful BFE GetByKey API.
        unsafe { self.0.as_ref() }.context("missing live WFP object")
    }
}

impl<T> Drop for EngineObject<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut pointer = self.0.cast();
            // SAFETY: BFE allocated this object via a GetByKey API.
            unsafe { wfp::FwpmFreeMemory0(&mut pointer) };
        }
    }
}

pub(super) fn strict_snapshot(
    engine: &Engine,
    expected_user: &UserMatchCondition,
    blocked_tcp: &[(u16, u16)],
) -> Result<()> {
    ensure!(
        !blocked_tcp.is_empty(),
        "strict WFP port complement is empty"
    );
    // A read-only transaction prevents an inconsistent mixture of old and
    // new filter objects during this readback. It is intentionally closed
    // before returning; process-lifetime protection requires separate authority.
    let mut transaction = engine.begin_read_transaction()?;
    verify_objects(engine)?;
    let count = visit_filter_policy(Some(blocked_tcp), true, |spec, provider, extra| {
        let mut filter = EngineObject::new();
        // SAFETY: engine handle is open, key lives through call, matching
        // allocation is released by EngineObject.
        ensure_success(
            unsafe { wfp::FwpmFilterGetByKey0(engine.handle, &spec.key, &mut filter.0) },
            &format!("read committed WFP filter {}", spec.name),
        )?;
        let mut expected = build_conditions(spec.conditions, expected_user);
        expected.extend_from_slice(extra);
        verify_filter(filter.get()?, spec, provider, &expected)
    })?;
    ensure!(
        count == super::all_filters().count(),
        "strict WFP filter inventory incomplete"
    );
    transaction.commit()
}

fn verify_objects(engine: &Engine) -> Result<()> {
    let mut provider = EngineObject::new();
    let mut sublayer = EngineObject::new();
    // SAFETY: live engine and static keys, matching BFE allocations.
    ensure_success(
        unsafe { wfp::FwpmProviderGetByKey0(engine.handle, &PROVIDER_KEY, &mut provider.0) },
        "read committed WFP provider",
    )?;
    ensure_success(
        unsafe { wfp::FwpmSubLayerGetByKey0(engine.handle, &SUBLAYER_KEY, &mut sublayer.0) },
        "read committed WFP sublayer",
    )?;
    let provider = provider.get()?;
    let sublayer = sublayer.get()?;
    let provider_key_matches = same_guid(&provider.providerKey, &PROVIDER_KEY);
    let provider_flags_match = provider.flags == wfp::FWPM_PROVIDER_FLAG_PERSISTENT;
    let provider_data_empty = provider.providerData.size == 0;
    let provider_service_name_absent = provider.serviceName.is_null();
    let sublayer_key_matches = same_guid(&sublayer.subLayerKey, &SUBLAYER_KEY);
    let sublayer_provider_matches = same_provider(sublayer.providerKey, Some(&PROVIDER_KEY));
    let sublayer_flags_match = sublayer.flags == wfp::FWPM_SUBLAYER_FLAG_PERSISTENT;
    let sublayer_data_empty = sublayer.providerData.size == 0;
    let sublayer_weight_matches = sublayer_weight_satisfies_policy(sublayer.weight);
    ensure!(
        provider_key_matches
            && provider_flags_match
            && provider_data_empty
            && provider_service_name_absent
            && sublayer_key_matches
            && sublayer_provider_matches
            && sublayer_flags_match
            && sublayer_data_empty
            && sublayer_weight_matches,
        "live WFP provider or sublayer differs from the owned policy (provider key/flags/data/service={provider_key_matches}/{:08X}/{}/{}, sublayer key/provider/flags/data/weight={sublayer_key_matches}/{sublayer_provider_matches}/{:08X}/{}/{:04X})",
        provider.flags,
        provider.providerData.size,
        !provider_service_name_absent,
        sublayer.flags,
        sublayer.providerData.size,
        sublayer.weight
    );
    Ok(())
}

/// BFE may move a requested sublayer weight to the closest available value.
/// See https://learn.microsoft.com/en-us/windows/win32/fwp/installing-a-provider.
/// The request remains pinned to the Codex value; accept only a readback with
/// equal or stronger precedence because every owned filter is an exact BLOCK
/// rule scoped to the sandbox identity and its declared network conditions.
fn sublayer_weight_satisfies_policy(actual: u16) -> bool {
    actual >= SUBLAYER_WEIGHT
}

fn verify_filter(
    actual: &wfp::FWPM_FILTER0,
    spec: &FilterSpec,
    provider: Option<&GUID>,
    expected: &[wfp::FWPM_FILTER_CONDITION0],
) -> Result<()> {
    // Permit only the documented indexing flag in addition to persistent.
    // In particular, a provider-backed filter disabled after BFE restart
    // cannot satisfy this witness.
    let allowed_flags = wfp::FWPM_FILTER_FLAG_PERSISTENT | wfp::FWPM_FILTER_FLAG_INDEXED;
    ensure!(
        same_guid(&actual.filterKey, &spec.key)
            && same_guid(&actual.layerKey, &spec.layer_key)
            && same_guid(&actual.subLayerKey, &SUBLAYER_KEY)
            && same_provider(actual.providerKey, provider)
            && actual.providerData.size == 0
            && actual.flags & wfp::FWPM_FILTER_FLAG_PERSISTENT != 0
            && actual.flags & !allowed_flags == 0
            && actual.action.r#type == wfp::FWP_ACTION_BLOCK
            // The installer requests automatic weight selection. The native
            // FWPM_FILTER0 distinguishes supplied weight from effectiveWeight.
            && actual.weight.r#type == wfp::FWP_EMPTY
            && actual.filterId != 0
            // The flags check excludes all provider-context variants.
            && unsafe { actual.Anonymous.rawContext == 0 },
        "live WFP filter shape differs: {}",
        spec.name
    );
    ensure!(
        actual.numFilterConditions as usize == expected.len() && !actual.filterCondition.is_null(),
        "live WFP conditions differ: {}",
        spec.name
    );
    // SAFETY: returned BFE allocation remains owned, non-null checked, size
    // limited to the known expected policy (and checked before creating slice).
    let actual_conditions =
        unsafe { slice::from_raw_parts(actual.filterCondition, expected.len()) };
    // Repeated consecutive remote-port conditions are alternatives. Do not
    // collapse them to a set or accept duplicate/different field sequences.
    for (actual, expected) in actual_conditions.iter().zip(expected) {
        ensure!(
            same_condition(actual, expected)?,
            "live WFP conditions differ: {}",
            spec.name
        );
    }
    Ok(())
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

fn same_provider(actual: *const GUID, expected: Option<&GUID>) -> bool {
    // SAFETY: provider pointer is either null or nested in a live BFE object.
    match (unsafe { actual.as_ref() }, expected) {
        (Some(a), Some(b)) => same_guid(a, b),
        (None, None) => true,
        _ => false,
    }
}

fn same_condition(
    a: &wfp::FWPM_FILTER_CONDITION0,
    b: &wfp::FWPM_FILTER_CONDITION0,
) -> Result<bool> {
    if !same_guid(&a.fieldKey, &b.fieldKey)
        || a.matchType != b.matchType
        || a.conditionValue.r#type != b.conditionValue.r#type
    {
        return Ok(false);
    }
    let a = &a.conditionValue;
    let b = &b.conditionValue;
    // SAFETY: union discriminants have been matched, and any nested pointers
    // remain live in the BFE allocation or in the expected condition storage.
    unsafe {
        Ok(match a.r#type {
            wfp::FWP_UINT8 => a.Anonymous.uint8 == b.Anonymous.uint8,
            wfp::FWP_UINT16 => a.Anonymous.uint16 == b.Anonymous.uint16,
            wfp::FWP_UINT32 => a.Anonymous.uint32 == b.Anonymous.uint32,
            wfp::FWP_RANGE_TYPE => {
                let a = a
                    .Anonymous
                    .rangeValue
                    .as_ref()
                    .context("missing WFP range")?;
                let b = b
                    .Anonymous
                    .rangeValue
                    .as_ref()
                    .context("missing expected range")?;
                same_port(&a.valueLow, &b.valueLow) && same_port(&a.valueHigh, &b.valueHigh)
            }
            wfp::FWP_SECURITY_DESCRIPTOR_TYPE => {
                let a = a
                    .Anonymous
                    .sd
                    .as_ref()
                    .context("missing WFP user descriptor")?;
                let b = b
                    .Anonymous
                    .sd
                    .as_ref()
                    .context("missing expected user descriptor")?;
                // Compare the DACL in the same Windows API canonical form, not
                // opaque allocation bytes, pointer addresses or account text.
                descriptor_dacl(a)? == descriptor_dacl(b)?
            }
            _ => anyhow::bail!("unsupported live WFP condition type"),
        })
    }
}

fn same_port(a: &wfp::FWP_VALUE0, b: &wfp::FWP_VALUE0) -> bool {
    a.r#type == wfp::FWP_UINT16
        && b.r#type == wfp::FWP_UINT16
        // SAFETY: both values have the checked uint16 discriminant.
        && unsafe { a.Anonymous.uint16 == b.Anonymous.uint16 }
}

/// LocalAlloc lifetime from the Windows SDDL conversion API.
struct LocalString(*mut u16);

impl Drop for LocalString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by ConvertSecurityDescriptorToStringSecurityDescriptorW.
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

fn descriptor_dacl(blob: &wfp::FWP_BYTE_BLOB) -> Result<Vec<u16>> {
    ensure!(
        !blob.data.is_null() && blob.size != 0,
        "empty WFP user descriptor"
    );
    let descriptor = blob.data.cast();
    let mut present = 0;
    let mut defaulted = 0;
    let mut acl = ptr::null_mut();
    // SAFETY: BFE or our own BuildSecurityDescriptorW supplied this allocation.
    ensure!(
        unsafe {
            IsValidSecurityDescriptor(descriptor) != 0
                && GetSecurityDescriptorLength(descriptor) <= blob.size
                && GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted)
                    != 0
        } && present != 0
            && !acl.is_null(),
        "invalid or unrestricted WFP user DACL"
    );
    let mut string = LocalString(ptr::null_mut());
    let mut length = 0;
    // SAFETY: descriptor validated above, valid out-parameters, allocation owned.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            1,
            DACL_SECURITY_INFORMATION,
            &mut string.0,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("read WFP user DACL");
    }
    ensure!(!string.0.is_null() && length > 1, "empty WFP user DACL");
    // SAFETY: native conversion returned a buffer and its WCHAR count.
    Ok(unsafe { slice::from_raw_parts(string.0, length as usize) }.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfe_sublayer_weight_must_meet_requested_minimum() {
        assert!(sublayer_weight_satisfies_policy(SUBLAYER_WEIGHT));
        assert!(sublayer_weight_satisfies_policy(SUBLAYER_WEIGHT + 3));
        assert!(!sublayer_weight_satisfies_policy(SUBLAYER_WEIGHT - 1));
    }

    #[test]
    fn readback_rejects_explicit_weight_even_with_other_matching_fields() {
        let spec = &super::super::STRICT_CLIENT[0];
        let mut conditions = [wfp::FWPM_FILTER_CONDITION0 {
            fieldKey: wfp::FWPM_CONDITION_IP_PROTOCOL,
            matchType: wfp::FWP_MATCH_EQUAL,
            conditionValue: wfp::FWP_CONDITION_VALUE0 {
                r#type: wfp::FWP_UINT8,
                Anonymous: wfp::FWP_CONDITION_VALUE0_0 { uint8: 6 },
            },
        }];
        let mut actual = wfp::FWPM_FILTER0 {
            filterKey: spec.key,
            layerKey: spec.layer_key,
            subLayerKey: SUBLAYER_KEY,
            flags: wfp::FWPM_FILTER_FLAG_PERSISTENT,
            weight: wfp::FWP_VALUE0 {
                r#type: wfp::FWP_EMPTY,
                Anonymous: Default::default(),
            },
            action: wfp::FWPM_ACTION0 {
                r#type: wfp::FWP_ACTION_BLOCK,
                Anonymous: Default::default(),
            },
            filterId: 1,
            numFilterConditions: 1,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        assert!(verify_filter(&actual, spec, None, &conditions).is_ok());
        actual.weight = wfp::FWP_VALUE0 {
            r#type: wfp::FWP_UINT8,
            Anonymous: wfp::FWP_VALUE0_0 { uint8: 0 },
        };
        assert!(verify_filter(&actual, spec, None, &conditions).is_err());
    }

    #[test]
    fn readback_does_not_equate_different_port_ranges_or_match_kinds() {
        let port = |value| wfp::FWP_VALUE0 {
            r#type: wfp::FWP_UINT16,
            Anonymous: wfp::FWP_VALUE0_0 { uint16: value },
        };
        let mut range = wfp::FWP_RANGE0 {
            valueLow: port(1),
            valueHigh: port(99),
        };
        let mut different = wfp::FWP_RANGE0 {
            valueLow: port(1),
            valueHigh: port(100),
        };
        let condition = |range| wfp::FWPM_FILTER_CONDITION0 {
            fieldKey: wfp::FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: wfp::FWP_MATCH_RANGE,
            conditionValue: wfp::FWP_CONDITION_VALUE0 {
                r#type: wfp::FWP_RANGE_TYPE,
                Anonymous: wfp::FWP_CONDITION_VALUE0_0 { rangeValue: range },
            },
        };
        let expected = condition(&mut range);
        assert!(same_condition(&expected, &expected).unwrap());
        let mut actual = condition(&mut different);
        assert!(!same_condition(&actual, &expected).unwrap());
        actual = expected;
        actual.matchType = wfp::FWP_MATCH_EQUAL;
        assert!(!same_condition(&actual, &expected).unwrap());
    }
}
