// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_CONNECT_V4;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_CONNECT_V6;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_LISTEN_V4;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_LISTEN_V6;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6;
use windows_sys::Win32::Networking::WinSock::IPPROTO_ICMP;
use windows_sys::Win32::Networking::WinSock::IPPROTO_ICMPV6;
use windows_sys::Win32::Networking::WinSock::IPPROTO_TCP;
use windows_sys::Win32::Networking::WinSock::IPPROTO_UDP;
use windows_sys::core::GUID;

#[derive(Clone, Copy)]
pub(super) enum ConditionSpec {
    User,
    Protocol(u8),
    NotProtocol(u8),
    RemoteIpv4Not(u32),
    RemotePort(u16),
}

#[derive(Clone, Copy)]
pub(super) struct FilterSpec {
    pub(super) key: GUID,
    pub(super) name: &'static str,
    pub(super) description: &'static str,
    pub(super) layer_key: GUID,
    pub(super) conditions: &'static [ConditionSpec],
}

// Consecutive conditions on the same WFP field match either port.
const DNS: &[ConditionSpec] = &[
    ConditionSpec::User,
    ConditionSpec::RemotePort(53),
    ConditionSpec::RemotePort(853),
];
const SMB: &[ConditionSpec] = &[
    ConditionSpec::User,
    ConditionSpec::RemotePort(445),
    ConditionSpec::RemotePort(139),
];
const UDP: &[ConditionSpec] = &[
    ConditionSpec::User,
    ConditionSpec::Protocol(IPPROTO_UDP as u8),
];
const TCP: &[ConditionSpec] = &[
    ConditionSpec::User,
    ConditionSpec::Protocol(IPPROTO_TCP as u8),
];

// Reuse the twelve keys so older Rejentt helpers can replace all filters on the next full setup.
pub(super) const BASE_FILTERS: &[FilterSpec] = &[
    FilterSpec {
        key: GUID::from_u128(0x6b8edab2_fe31_5f8a_9af4_f4b9a6ef0b94),
        name: "rejentt_wfp_icmp_connect_v4",
        description: "Block sandbox-account ICMP connect v4",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: &[
            ConditionSpec::User,
            ConditionSpec::Protocol(IPPROTO_ICMP as u8),
        ],
    },
    FilterSpec {
        key: GUID::from_u128(0xf83055f2_093a_5544_a793_2cdd59b917f7),
        name: "rejentt_wfp_icmp_connect_v6",
        description: "Block sandbox-account ICMP connect v6",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        conditions: &[
            ConditionSpec::User,
            ConditionSpec::Protocol(IPPROTO_ICMPV6 as u8),
        ],
    },
    FilterSpec {
        key: GUID::from_u128(0x905aedcf_fce8_5e54_aa6e_9c60e6036aa5),
        name: "rejentt_wfp_icmp_assign_v4",
        description: "Block sandbox-account ICMP resource assignment v4",
        layer_key: FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        conditions: &[
            ConditionSpec::User,
            ConditionSpec::Protocol(IPPROTO_ICMP as u8),
        ],
    },
    FilterSpec {
        key: GUID::from_u128(0x58e0ad3b_a35b_5f72_99aa_c419f853504f),
        name: "rejentt_wfp_icmp_assign_v6",
        description: "Block sandbox-account ICMP resource assignment v6",
        layer_key: FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        conditions: &[
            ConditionSpec::User,
            ConditionSpec::Protocol(IPPROTO_ICMPV6 as u8),
        ],
    },
    // NAME_RESOLUTION_CACHE filters are intentionally omitted because ordinary
    // static filter shapes returned FWP_E_OUT_OF_BOUNDS during validation.
    FilterSpec {
        key: GUID::from_u128(0xbf565fad_1658_5268_b06c_21d8bf15f317),
        name: "rejentt_wfp_dns_v4",
        description: "Block sandbox-account DNS ports 53 and 853 v4",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: DNS,
    },
    FilterSpec {
        key: GUID::from_u128(0x5d01a789_f4d1_5735_a892_6e9051afffd5),
        name: "rejentt_wfp_dns_v6",
        description: "Block sandbox-account DNS ports 53 and 853 v6",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        conditions: DNS,
    },
    FilterSpec {
        key: GUID::from_u128(0x39908562_c3ae_5428_a319_a87f157e7f9c),
        name: "rejentt_wfp_smb_v4",
        description: "Block sandbox-account SMB ports 445 and 139 v4",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: SMB,
    },
    FilterSpec {
        key: GUID::from_u128(0x1ac3688b_9edd_56f6_a76e_132a423b497c),
        name: "rejentt_wfp_smb_v6",
        description: "Block sandbox-account SMB ports 445 and 139 v6",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        conditions: SMB,
    },
];

pub(super) const LOOPBACK_UDP: &[FilterSpec] = &[
    FilterSpec {
        key: GUID::from_u128(0x804cd5e7_7325_5011_9de1_7975a943941c),
        name: "rejentt_wfp_loopback_udp_v4",
        description: "Block unapproved offline sandbox loopback UDP v4",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: UDP,
    },
    FilterSpec {
        key: GUID::from_u128(0xd3dbc334_c8ef_5b38_b164_ef1ac86386ca),
        name: "rejentt_wfp_loopback_udp_v6",
        description: "Block unapproved offline sandbox loopback UDP v6",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        conditions: UDP,
    },
];

pub(super) const LOOPBACK_TCP: &[FilterSpec] = &[
    FilterSpec {
        key: GUID::from_u128(0xd2c75d9e_ff5b_5c91_a2bf_9df02a7ecc5e),
        name: "rejentt_wfp_loopback_tcp_v4",
        description: "Block unapproved offline sandbox loopback TCP v4",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: TCP,
    },
    FilterSpec {
        key: GUID::from_u128(0xc764a451_66ad_580b_8efd_e0c4a541c4e0),
        name: "rejentt_wfp_loopback_tcp_v6",
        description: "Block unapproved offline sandbox loopback TCP v6",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        conditions: TCP,
    },
];

// Dedicated canonical IPv4 managed client policy. These keys are stable and
// owned by the same transactional installer and uninstaller as the pinned filters.
const USER: &[ConditionSpec] = &[ConditionSpec::User];

pub(super) const STRICT_CLIENT: &[FilterSpec] = &[
    FilterSpec {
        key: GUID::from_u128(0x4af12c4d_762b_4c24_a8f2_b23970bc0b01),
        name: "rejentt_wfp_client_noncanonical_v4",
        description: "Block every noncanonical IPv4 destination for managed client",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: &[
            ConditionSpec::User,
            ConditionSpec::RemoteIpv4Not(0x7f000001),
        ],
    },
    FilterSpec {
        key: GUID::from_u128(0x4af12c4d_762b_4c24_a8f2_b23970bc0b02),
        name: "rejentt_wfp_client_nontcp_v4",
        description: "Block non-TCP connects for managed client",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: &[
            ConditionSpec::User,
            ConditionSpec::NotProtocol(IPPROTO_TCP as u8),
        ],
    },
    FilterSpec {
        key: GUID::from_u128(0x4af12c4d_762b_4c24_a8f2_b23970bc0b03),
        name: "rejentt_wfp_client_connect_v6",
        description: "Block IPv6 and mapped socket connects for IPv4 managed client",
        layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        conditions: USER,
    },
    FilterSpec {
        key: GUID::from_u128(0x4af12c4d_762b_4c24_a8f2_b23970bc0b06),
        name: "rejentt_wfp_client_listen_v4",
        description: "Block managed client TCP listen v4",
        layer_key: FWPM_LAYER_ALE_AUTH_LISTEN_V4,
        conditions: USER,
    },
    FilterSpec {
        key: GUID::from_u128(0x4af12c4d_762b_4c24_a8f2_b23970bc0b07),
        name: "rejentt_wfp_client_listen_v6",
        description: "Block managed client TCP listen v6",
        layer_key: FWPM_LAYER_ALE_AUTH_LISTEN_V6,
        conditions: USER,
    },
    FilterSpec {
        key: GUID::from_u128(0x4af12c4d_762b_4c24_a8f2_b23970bc0b08),
        name: "rejentt_wfp_client_receive_v4",
        description: "Block new inbound managed client flows v4",
        layer_key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        conditions: USER,
    },
    FilterSpec {
        key: GUID::from_u128(0x4af12c4d_762b_4c24_a8f2_b23970bc0b09),
        name: "rejentt_wfp_client_receive_v6",
        description: "Block new inbound managed client flows v6",
        layer_key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        conditions: USER,
    },
];

pub(super) fn all_filters() -> impl Iterator<Item = &'static FilterSpec> {
    BASE_FILTERS
        .iter()
        .chain(LOOPBACK_UDP)
        .chain(LOOPBACK_TCP)
        .chain(STRICT_CLIENT)
}
