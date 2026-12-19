//! Owns the current thread's COM apartment while using Windows Firewall APIs.

use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::COINIT_APARTMENTTHREADED;
use windows::Win32::System::Com::CoInitializeEx;
use windows::Win32::System::Com::CoUninitialize;

pub(crate) struct FirewallComApartment {
    initialized: bool,
}

impl FirewallComApartment {
    pub(crate) fn initialize() -> windows::core::Result<Self> {
        let result = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if result.is_err() && result != RPC_E_CHANGED_MODE {
            return Err(windows::core::Error::from_hresult(result));
        }
        Ok(Self {
            initialized: result.is_ok(),
        })
    }
}

impl Drop for FirewallComApartment {
    fn drop(&mut self) {
        if self.initialized {
            unsafe { CoUninitialize() };
        }
    }
}
