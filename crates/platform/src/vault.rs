//! Secrets at rest and cryptographic randomness, through Windows.
use crate::Result;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, CryptProtectData, CryptUnprotectData, BCRYPT_USE_SYSTEM_PREFERRED_RNG, CRYPT_INTEGER_BLOB};

/// Encrypts bytes for the current Windows user. Another account or machine cannot read them.
pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(&input, PCWSTR::null(), None, None, None, 0x1, &mut out)?;
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(out.pbData as _)));
        Ok(bytes)
    }
}

/// Decrypts what `protect` wrote for this Windows user.
pub fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&input, None, None, None, None, 0x1, &mut out)?;
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(out.pbData as _)));
        Ok(bytes)
    }
}

/// Cryptographically secure random bytes.
pub fn random(bytes: &mut [u8]) -> Result<()> {
    unsafe {
        BCryptGenRandom(None, bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG).ok()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_bytes_round_trip_and_do_not_contain_the_secret() {
        let secret = b"refresh-token-example-123";
        let locked = protect(secret).unwrap();
        assert_ne!(locked, secret);
        assert!(!locked.windows(secret.len()).any(|w| w == secret));
        assert_eq!(unprotect(&locked).unwrap(), secret);
        assert!(unprotect(b"not a protected blob").is_err());
    }

    #[test]
    fn random_is_not_all_zeroes() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        random(&mut a).unwrap();
        random(&mut b).unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }
}
