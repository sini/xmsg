use crate::fed::spki_sha256_from_der;
use crate::pairing::auth::DeviceId;
use crate::pairing::codec::SpkiDeviceId;
use crate::pairing::store;
use rusqlite::Connection;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;

pub const CERT_LIFETIME_DAYS: i64 = 365;
pub const RENEWAL_WINDOW_DAYS: i64 = 30;
pub const PENDING_KEY_FILENAME: &str = "fed.key.pending";
pub const KEY_FILENAME: &str = "fed.key";
pub const CERT_FILENAME: &str = "fed.crt";
pub const LOCK_FILENAME: &str = "fed-key.lock";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityManagement {
    Managed,
    ExternalFlags,
    CaEnrolled,
}

impl IdentityManagement {
    pub fn manager_label(&self) -> &'static str {
        match self {
            Self::Managed => "node-managed",
            Self::ExternalFlags => "external --fed-cert/--fed-key flags",
            Self::CaEnrolled => "CA enrollment (--enroll-state)",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LoadedCredentials {
    pub cert_der: Vec<u8>,
    pub cert_chain_der: Vec<Vec<u8>>,
    pub key_der: Vec<u8>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub device_id: DeviceId,
}

#[derive(Clone, Debug)]
pub struct IdentityOutcome {
    pub credentials: Option<LoadedCredentials>,
    pub status_error: Option<String>,
    pub management: IdentityManagement,
    pub recorded_device_id: Option<DeviceId>,
}

pub type FailPointFn = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

#[derive(Clone, Default)]
pub struct LifecycleHooks {
    pub fail_point: Option<FailPointFn>,
}

impl LifecycleHooks {
    pub fn check(&self, point: &str) -> Result<(), String> {
        if let Some(f) = &self.fail_point {
            f(point)?;
        }
        Ok(())
    }
}

struct FedKeyLock(File);

impl FedKeyLock {
    fn acquire(state_root: &Path) -> Result<Self, String> {
        let lock_path = state_root.join(LOCK_FILENAME);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("failed to open {}: {e}", lock_path.display()))?;
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                return Ok(Self(file));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!(
                    "failed to flock {}: {e}",
                    lock_path.display(),
                    e = err
                ));
            }
        }
    }
}

impl Drop for FedKeyLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn fsync_dir(dir: &Path) -> Result<(), String> {
    let dir_file = File::open(dir)
        .map_err(|e| format!("failed to open directory {} for fsync: {e}", dir.display()))?;
    dir_file
        .sync_all()
        .map_err(|e| format!("failed to fsync directory {}: {e}", dir.display()))?;
    Ok(())
}

fn write_file_sync(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("failed to create {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("failed to chmod {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to fsync {}: {e}", path.display()))?;
    Ok(())
}

fn atomic_write_file(
    dir: &Path,
    target_name: &str,
    bytes: &[u8],
    mode: u32,
    hooks: &LifecycleHooks,
    hook_point: &str,
) -> Result<PathBuf, String> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = dir.join(format!(".{target_name}.tmp.{pid}.{seq}"));
    let write_res = (|| -> Result<(), String> {
        hooks.check(hook_point)?;
        write_file_sync(&tmp_path, bytes, mode)?;
        let target = dir.join(target_name);
        fs::rename(&tmp_path, &target).map_err(|e| {
            format!(
                "failed to rename {} -> {}: {e}",
                tmp_path.display(),
                target.display()
            )
        })?;
        fsync_dir(dir)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(dir.join(target_name))
}

fn cleanup_temp_files(state_root: &Path) {
    let Ok(entries) = fs::read_dir(state_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // Never delete fed.key.pending here; recover_pending_reset handles it.
        if (name.starts_with(".fed.key.tmp.") || name.starts_with(".fed.crt.tmp."))
            && name != PENDING_KEY_FILENAME
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub fn device_id_from_key_pair(kp: &rcgen::KeyPair) -> DeviceId {
    use rcgen::PublicKeyData;
    let spki = kp.subject_public_key_info();
    let digest = Sha256::digest(spki);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn device_id_from_cert_der(cert_der: &[u8]) -> Result<DeviceId, String> {
    let hex_pin = spki_sha256_from_der(cert_der)?;
    let bytes = hex::decode(&hex_pin).map_err(|e| format!("invalid SPKI hex: {e}"))?;
    let dev: DeviceId = bytes
        .try_into()
        .map_err(|_| "SPKI hash must be 32 bytes".to_string())?;
    Ok(dev)
}

pub fn cert_needs_renewal(cert_der: &[u8], now: OffsetDateTime) -> Result<bool, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| format!("failed to parse X.509 certificate: {e}"))?;
    let not_after = cert.validity().not_after.to_datetime();
    Ok(not_after <= now + Duration::days(RENEWAL_WINDOW_DAYS))
}

pub fn cert_not_after(cert_der: &[u8]) -> Result<OffsetDateTime, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| format!("failed to parse X.509 certificate: {e}"))?;
    Ok(cert.validity().not_after.to_datetime())
}

pub fn sign_365_day_cert_from_key_pem(
    key_pem: &str,
    host_name: &str,
    now: OffsetDateTime,
) -> Result<(String, Vec<u8>, DeviceId), String> {
    let kp = rcgen::KeyPair::from_pem(key_pem)
        .map_err(|e| format!("failed to parse Ed25519 key PEM: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec![host_name.to_string()])
        .map_err(|e| format!("failed to create cert params: {e}"))?;
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(CERT_LIFETIME_DAYS);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, host_name);
    let cert = params
        .self_signed(&kp)
        .map_err(|e| format!("failed to self-sign certificate: {e}"))?;
    let cert_der = cert.der().to_vec();
    let dev_id = device_id_from_cert_der(&cert_der)?;
    Ok((cert.pem(), cert_der, dev_id))
}

pub fn parse_cert_pem(cert_pem: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse cert pem: {e}"))?;
    if certs.is_empty() {
        return Err("cert file contains 0 certificates".to_string());
    }
    let cert_der = certs[0].to_vec();
    let chain = certs.into_iter().map(|c| c.to_vec()).collect();
    Ok((cert_der, chain))
}

pub fn parse_key_pem_der(key_pem: &[u8]) -> Result<Vec<u8>, String> {
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| format!("failed to parse key pem: {e}"))?;
    Ok(key.secret_der().to_vec())
}

fn recovery_message(key_path: &Path, reason: &str) -> String {
    format!(
        "{reason} (path: {}); local bus stays up with federation off. \
         Restore {} or run `xmsg pair reset` to establish a new identity.",
        key_path.display(),
        key_path.display()
    )
}

fn cert_recovery_message(cert_path: &Path, reason: &str) -> String {
    format!(
        "{reason} (path: {}); local bus stays up with federation off. \
         Move {} aside and restart `xmsg serve`; it will be recreated from the key with the same ID.",
        cert_path.display(),
        cert_path.display()
    )
}

fn recover_pending_reset(
    state_root: &Path,
    db: &Connection,
    key_path: &Path,
) -> Result<(), String> {
    let pending_path = state_root.join(PENDING_KEY_FILENAME);
    if !pending_path.exists() {
        return Ok(());
    }
    let pending_pem = fs::read_to_string(&pending_path)
        .map_err(|e| format!("failed to read {}: {e}", pending_path.display()))?;
    let pending_kp = rcgen::KeyPair::from_pem(&pending_pem)
        .map_err(|e| format!("invalid {}: {e}", pending_path.display()))?;
    let pending_id = device_id_from_key_pair(&pending_kp);
    let recorded_id = store::pairing_meta_device_id(db).map_err(|e| e.to_string())?;

    if recorded_id == Some(pending_id) {
        let key_matches = if key_path.exists() {
            fs::read_to_string(key_path)
                .ok()
                .and_then(|p| rcgen::KeyPair::from_pem(&p).ok())
                .map(|kp| device_id_from_key_pair(&kp) == pending_id)
                .unwrap_or(false)
        } else {
            false
        };
        if !key_matches {
            let cert_path = state_root.join(CERT_FILENAME);
            match fs::remove_file(&cert_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "failed to remove stale federation certificate {}: {e}",
                        cert_path.display()
                    ));
                }
            }
            fsync_dir(state_root)?;
            fs::rename(&pending_path, key_path).map_err(|e| {
                format!(
                    "failed to finish reset rename {} -> {}: {e}",
                    pending_path.display(),
                    key_path.display()
                )
            })?;
            fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to chmod {}: {e}", key_path.display()))?;
            fsync_dir(state_root)?;
        } else {
            let _ = fs::remove_file(&pending_path);
        }
    } else {
        // Reset never committed in SQLite; keep the old key and discard pending.
        let _ = fs::remove_file(&pending_path);
    }
    Ok(())
}

pub fn cancel_open_intents(conn: &Connection) {
    let _ = store::cancel_open_intents(conn);
}

#[allow(clippy::too_many_arguments)]
pub fn load_or_init_identity(
    state_root: &Path,
    db: &Connection,
    explicit_cert: Option<&Path>,
    explicit_key: Option<&Path>,
    ca_enrolled: bool,
    host_name: &str,
    now: OffsetDateTime,
    hooks: &LifecycleHooks,
) -> Result<IdentityOutcome, String> {
    if ca_enrolled && (explicit_cert.is_none() || explicit_key.is_none()) {
        return Err("CA-enrolled node cannot use node-managed federation identity".into());
    }
    if let (Some(cert_path), Some(key_path)) = (explicit_cert, explicit_key) {
        let cert_pem = fs::read(cert_path)
            .map_err(|e| format!("failed to read fed cert at {}: {e}", cert_path.display()))?;
        let key_pem = fs::read(key_path)
            .map_err(|e| format!("failed to read fed key at {}: {e}", key_path.display()))?;
        let (cert_der, cert_chain_der) = parse_cert_pem(&cert_pem)?;
        let key_der = parse_key_pem_der(&key_pem)?;
        let dev_id = device_id_from_cert_der(&cert_der)?;
        let management = if ca_enrolled {
            IdentityManagement::CaEnrolled
        } else {
            IdentityManagement::ExternalFlags
        };
        if !ca_enrolled {
            let recorded = store::pairing_meta_device_id(db).map_err(|e| e.to_string())?;
            match recorded {
                None => {
                    store::set_pairing_meta_device_id(db, &dev_id).map_err(|e| e.to_string())?;
                }
                Some(prev) if prev != dev_id => {
                    tracing::warn!(
                        old_id = %SpkiDeviceId(prev).to_device_id_string(),
                        new_id = %SpkiDeviceId(dev_id).to_device_id_string(),
                        "external --fed-cert/--fed-key changed device ID; updating recorded identity"
                    );
                    store::set_pairing_meta_device_id(db, &dev_id).map_err(|e| e.to_string())?;
                }
                Some(_) => {}
            }
        }
        return Ok(IdentityOutcome {
            credentials: Some(LoadedCredentials {
                cert_der,
                cert_chain_der,
                key_der,
                cert_path: cert_path.to_path_buf(),
                key_path: key_path.to_path_buf(),
                device_id: dev_id,
            }),
            status_error: None,
            management,
            recorded_device_id: Some(dev_id),
        });
    }

    load_or_init_managed_identity(state_root, db, host_name, now, hooks)
}

fn managed_error_outcome(
    key_path: &Path,
    recorded_device_id: Option<DeviceId>,
    err: &str,
) -> IdentityOutcome {
    IdentityOutcome {
        credentials: None,
        status_error: Some(recovery_message(key_path, err)),
        management: IdentityManagement::Managed,
        recorded_device_id,
    }
}

fn load_or_init_managed_identity(
    state_root: &Path,
    db: &Connection,
    host_name: &str,
    now: OffsetDateTime,
    hooks: &LifecycleHooks,
) -> Result<IdentityOutcome, String> {
    let key_path = state_root.join(KEY_FILENAME);
    let cert_path = state_root.join(CERT_FILENAME);
    let recorded_hint = store::pairing_meta_device_id(db).ok().flatten();

    let _lock = match FedKeyLock::acquire(state_root) {
        Ok(l) => l,
        Err(e) => return Ok(managed_error_outcome(&key_path, recorded_hint, &e)),
    };
    cleanup_temp_files(state_root);

    if let Err(e) = recover_pending_reset(state_root, db, &key_path) {
        let recorded = store::pairing_meta_device_id(db).ok().flatten();
        return Ok(managed_error_outcome(&key_path, recorded, &e));
    }

    if key_path.exists() {
        let meta = match fs::metadata(&key_path) {
            Ok(m) => m,
            Err(e) => {
                let recorded = store::pairing_meta_device_id(db).ok().flatten();
                return Ok(IdentityOutcome {
                    credentials: None,
                    status_error: Some(recovery_message(
                        &key_path,
                        &format!("failed to stat federation key: {e}"),
                    )),
                    management: IdentityManagement::Managed,
                    recorded_device_id: recorded,
                });
            }
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            let recorded = store::pairing_meta_device_id(db).ok().flatten();
            return Ok(IdentityOutcome {
                credentials: None,
                status_error: Some(recovery_message(
                    &key_path,
                    &format!("federation key permissions are {mode:04o}, expected 0600"),
                )),
                management: IdentityManagement::Managed,
                recorded_device_id: recorded,
            });
        }
        let key_pem = match fs::read_to_string(&key_path) {
            Ok(p) => p,
            Err(e) => {
                let recorded = store::pairing_meta_device_id(db).ok().flatten();
                return Ok(IdentityOutcome {
                    credentials: None,
                    status_error: Some(recovery_message(
                        &key_path,
                        &format!("failed to read federation key: {e}"),
                    )),
                    management: IdentityManagement::Managed,
                    recorded_device_id: recorded,
                });
            }
        };
        let kp = match rcgen::KeyPair::from_pem(&key_pem) {
            Ok(k) => k,
            Err(e) => {
                let recorded = store::pairing_meta_device_id(db).ok().flatten();
                return Ok(IdentityOutcome {
                    credentials: None,
                    status_error: Some(recovery_message(
                        &key_path,
                        &format!("failed to parse federation key: {e}"),
                    )),
                    management: IdentityManagement::Managed,
                    recorded_device_id: recorded,
                });
            }
        };
        let key_dev_id = device_id_from_key_pair(&kp);
        let key_der = match parse_key_pem_der(key_pem.as_bytes()) {
            Ok(d) => d,
            Err(e) => {
                let recorded = store::pairing_meta_device_id(db).ok().flatten();
                return Ok(IdentityOutcome {
                    credentials: None,
                    status_error: Some(recovery_message(&key_path, &e)),
                    management: IdentityManagement::Managed,
                    recorded_device_id: recorded,
                });
            }
        };

        let recorded = match store::pairing_meta_device_id(db) {
            Ok(r) => r,
            Err(e) => return Ok(managed_error_outcome(&key_path, None, &e.to_string())),
        };
        match recorded {
            None => {
                if let Err(e) = store::set_pairing_meta_device_id(db, &key_dev_id) {
                    return Ok(managed_error_outcome(&key_path, None, &e.to_string()));
                }
            }
            Some(prev) if prev != key_dev_id => {
                return Ok(IdentityOutcome {
                    credentials: None,
                    status_error: Some(recovery_message(
                        &key_path,
                        &format!(
                            "federation key device ID {} does not match recorded identity {}",
                            SpkiDeviceId(key_dev_id).to_device_id_string(),
                            SpkiDeviceId(prev).to_device_id_string()
                        ),
                    )),
                    management: IdentityManagement::Managed,
                    recorded_device_id: Some(prev),
                });
            }
            Some(_) => {}
        }

        let (cert_der, cert_chain_der) = if cert_path.exists() {
            let cert_pem = match fs::read(&cert_path) {
                Ok(b) => b,
                Err(e) => {
                    return Ok(IdentityOutcome {
                        credentials: None,
                        status_error: Some(cert_recovery_message(
                            &cert_path,
                            &format!("failed to read federation certificate: {e}"),
                        )),
                        management: IdentityManagement::Managed,
                        recorded_device_id: Some(key_dev_id),
                    });
                }
            };
            let (c_der, chain) = match parse_cert_pem(&cert_pem) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(IdentityOutcome {
                        credentials: None,
                        status_error: Some(cert_recovery_message(&cert_path, &e)),
                        management: IdentityManagement::Managed,
                        recorded_device_id: Some(key_dev_id),
                    });
                }
            };
            let cert_dev_id = match device_id_from_cert_der(&c_der) {
                Ok(d) => d,
                Err(e) => {
                    return Ok(IdentityOutcome {
                        credentials: None,
                        status_error: Some(cert_recovery_message(&cert_path, &e)),
                        management: IdentityManagement::Managed,
                        recorded_device_id: Some(key_dev_id),
                    });
                }
            };
            if cert_dev_id != key_dev_id {
                return Ok(IdentityOutcome {
                    credentials: None,
                    status_error: Some(cert_recovery_message(
                        &cert_path,
                        &format!(
                            "federation key ({}) does not match certificate ({}) at {}",
                            SpkiDeviceId(key_dev_id).to_device_id_string(),
                            SpkiDeviceId(cert_dev_id).to_device_id_string(),
                            cert_path.display()
                        ),
                    )),
                    management: IdentityManagement::Managed,
                    recorded_device_id: Some(key_dev_id),
                });
            }
            match cert_needs_renewal(&c_der, now) {
                Ok(true) => {
                    let renewed = sign_365_day_cert_from_key_pem(&key_pem, host_name, now)
                        .and_then(|(new_pem, new_der, _)| {
                            atomic_write_file(
                                state_root,
                                CERT_FILENAME,
                                new_pem.as_bytes(),
                                0o644,
                                hooks,
                                "write_cert_error",
                            )?;
                            Ok((new_der.clone(), vec![new_der]))
                        });
                    match renewed {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::warn!(
                                "federation certificate renewal failed (continuing with current matching certificate and will retry): {e}"
                            );
                            (c_der, chain)
                        }
                    }
                }
                Ok(false) => (c_der, chain),
                Err(e) => {
                    tracing::warn!(
                        "federation certificate expiry check failed (continuing with current matching certificate): {e}"
                    );
                    (c_der, chain)
                }
            }
        } else {
            // Re-derive fed.crt from existing fed.key.
            let (new_pem, new_der, _) =
                match sign_365_day_cert_from_key_pem(&key_pem, host_name, now) {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(managed_error_outcome(&cert_path, Some(key_dev_id), &e));
                    }
                };
            if let Err(e) = atomic_write_file(
                state_root,
                CERT_FILENAME,
                new_pem.as_bytes(),
                0o644,
                hooks,
                "write_cert_error",
            ) {
                return Ok(managed_error_outcome(&cert_path, Some(key_dev_id), &e));
            }
            (new_der.clone(), vec![new_der])
        };

        return Ok(IdentityOutcome {
            credentials: Some(LoadedCredentials {
                cert_der,
                cert_chain_der,
                key_der,
                cert_path,
                key_path,
                device_id: key_dev_id,
            }),
            status_error: None,
            management: IdentityManagement::Managed,
            recorded_device_id: Some(key_dev_id),
        });
    }

    // key_path does not exist.
    let recorded = match store::pairing_meta_device_id(db) {
        Ok(r) => r,
        Err(e) => return Ok(managed_error_outcome(&key_path, None, &e.to_string())),
    };
    let has_history = match store::has_any_pairing_authority_history(db) {
        Ok(h) => h,
        Err(e) => return Ok(managed_error_outcome(&key_path, recorded, &e.to_string())),
    };
    let first_run_eligible = recorded.is_none() && !cert_path.exists() && !has_history;

    if !first_run_eligible {
        return Ok(managed_error_outcome(
            &key_path,
            recorded,
            "missing federation key after node identity or pairing history was established",
        ));
    }

    // First run: 1) write fed.key, 2) record device_id, 3) write fed.crt.
    let kp = match rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519) {
        Ok(k) => k,
        Err(e) => {
            return Ok(managed_error_outcome(
                &key_path,
                None,
                &format!("failed to generate Ed25519 keypair: {e}"),
            ));
        }
    };
    let key_pem = kp.serialize_pem();
    let key_der = match parse_key_pem_der(key_pem.as_bytes()) {
        Ok(d) => d,
        Err(e) => return Ok(managed_error_outcome(&key_path, None, &e)),
    };
    let dev_id = device_id_from_key_pair(&kp);

    if let Err(e) = atomic_write_file(
        state_root,
        KEY_FILENAME,
        key_pem.as_bytes(),
        0o600,
        hooks,
        "write_key_error",
    ) {
        return Ok(managed_error_outcome(&key_path, None, &e));
    }
    hooks.check("after_key_before_record")?;

    if let Err(e) = store::set_pairing_meta_device_id(db, &dev_id) {
        return Ok(managed_error_outcome(&key_path, None, &e.to_string()));
    }
    hooks.check("after_record_before_cert")?;

    let (cert_pem, cert_der, _) = match sign_365_day_cert_from_key_pem(&key_pem, host_name, now) {
        Ok(v) => v,
        Err(e) => return Ok(managed_error_outcome(&cert_path, Some(dev_id), &e)),
    };
    if let Err(e) = atomic_write_file(
        state_root,
        CERT_FILENAME,
        cert_pem.as_bytes(),
        0o644,
        hooks,
        "write_cert_error",
    ) {
        return Ok(managed_error_outcome(&cert_path, Some(dev_id), &e));
    }

    Ok(IdentityOutcome {
        credentials: Some(LoadedCredentials {
            cert_der: cert_der.clone(),
            cert_chain_der: vec![cert_der],
            key_der,
            cert_path,
            key_path,
            device_id: dev_id,
        }),
        status_error: None,
        management: IdentityManagement::Managed,
        recorded_device_id: Some(dev_id),
    })
}

pub fn renew_cert_if_due(
    state_root: &Path,
    host_name: &str,
    now: OffsetDateTime,
    hooks: &LifecycleHooks,
) -> Result<Option<LoadedCredentials>, String> {
    let _lock = FedKeyLock::acquire(state_root)?;
    let key_path = state_root.join(KEY_FILENAME);
    let cert_path = state_root.join(CERT_FILENAME);
    if !key_path.exists() || !cert_path.exists() {
        return Ok(None);
    }
    let cert_pem =
        fs::read(&cert_path).map_err(|e| format!("failed to read {}: {e}", cert_path.display()))?;
    let (cert_der, _) = parse_cert_pem(&cert_pem)?;
    if !cert_needs_renewal(&cert_der, now)? {
        return Ok(None);
    }
    let key_pem = fs::read_to_string(&key_path)
        .map_err(|e| format!("failed to read {}: {e}", key_path.display()))?;
    let key_der = parse_key_pem_der(key_pem.as_bytes())?;
    let (new_pem, new_der, dev_id) = sign_365_day_cert_from_key_pem(&key_pem, host_name, now)?;
    atomic_write_file(
        state_root,
        CERT_FILENAME,
        new_pem.as_bytes(),
        0o644,
        hooks,
        "write_cert_error",
    )?;
    Ok(Some(LoadedCredentials {
        cert_der: new_der.clone(),
        cert_chain_der: vec![new_der],
        key_der,
        cert_path,
        key_path,
        device_id: dev_id,
    }))
}

pub struct ResetResult {
    pub new_device_id: DeviceId,
    pub credentials: Option<LoadedCredentials>,
    pub committed_revision: u64,
    pub post_commit_error: Option<String>,
}

pub fn reset_managed_identity(
    state_root: &Path,
    db: &Connection,
    management: &IdentityManagement,
    expected_old: Option<&DeviceId>,
    host_name: &str,
    now: OffsetDateTime,
    hooks: &LifecycleHooks,
) -> Result<ResetResult, String> {
    if !matches!(management, IdentityManagement::Managed) {
        return Err(format!(
            "cannot reset: federation key is managed by {}",
            management.manager_label()
        ));
    }
    let _lock = FedKeyLock::acquire(state_root)?;

    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| format!("failed to generate Ed25519 keypair: {e}"))?;
    let new_key_pem = kp.serialize_pem();
    let new_key_der = parse_key_pem_der(new_key_pem.as_bytes())?;
    let new_dev_id = device_id_from_key_pair(&kp);

    let pending_path = state_root.join(PENDING_KEY_FILENAME);
    write_file_sync(&pending_path, new_key_pem.as_bytes(), 0o600)?;
    hooks.check("reset_after_pending_before_db")?;

    let committed_revision =
        store::reset_identity(db, expected_old, &new_dev_id).map_err(|e| e.to_string())?;

    let post_commit = (|| -> Result<LoadedCredentials, String> {
        hooks.check("reset_after_db_before_rename")?;

        let old_cert_path = state_root.join(CERT_FILENAME);
        match fs::remove_file(&old_cert_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "failed to remove old federation certificate {}: {e}",
                    old_cert_path.display()
                ));
            }
        }
        fsync_dir(state_root)?;

        let key_path = state_root.join(KEY_FILENAME);
        fs::rename(&pending_path, &key_path).map_err(|e| {
            format!(
                "failed to rename {} -> {}: {e}",
                pending_path.display(),
                key_path.display()
            )
        })?;
        fsync_dir(state_root)?;
        hooks.check("reset_after_rename_before_cert")?;

        let (cert_pem, cert_der, _) = sign_365_day_cert_from_key_pem(&new_key_pem, host_name, now)?;
        let cert_path = atomic_write_file(
            state_root,
            CERT_FILENAME,
            cert_pem.as_bytes(),
            0o644,
            hooks,
            "write_cert_error",
        )?;

        Ok(LoadedCredentials {
            cert_der: cert_der.clone(),
            cert_chain_der: vec![cert_der],
            key_der: new_key_der,
            cert_path,
            key_path,
            device_id: new_dev_id,
        })
    })();

    match post_commit {
        Ok(credentials) => Ok(ResetResult {
            new_device_id: new_dev_id,
            credentials: Some(credentials),
            committed_revision,
            post_commit_error: None,
        }),
        Err(e) => Ok(ResetResult {
            new_device_id: new_dev_id,
            credentials: None,
            committed_revision,
            post_commit_error: Some(e),
        }),
    }
}

#[derive(Clone)]
pub struct IdentityRuntimeState {
    pub state_root: PathBuf,
    pub management: IdentityManagement,
    pub status_error: Option<String>,
    pub recorded_device_id: Option<DeviceId>,
    pub bound_fed_addr: Option<String>,
    pub reset_tx: watch::Sender<u64>,
    pub reloader: Option<Arc<crate::fed::CredentialReloader>>,
    pub node_name: String,
}

/// Keyed by the database's address. The held `Weak` keeps that address from being reused.
type IdentityRuntimes = HashMap<usize, (Weak<Mutex<Connection>>, IdentityRuntimeState)>;

static IDENTITY_RUNTIMES: OnceLock<Mutex<IdentityRuntimes>> = OnceLock::new();

fn runtime_map() -> &'static Mutex<IdentityRuntimes> {
    IDENTITY_RUNTIMES.get_or_init(Mutex::default)
}

pub fn register_runtime(db: &Arc<Mutex<Connection>>, state: IdentityRuntimeState) {
    let key = Arc::as_ptr(db) as usize;
    let mut map = runtime_map().lock().unwrap();
    map.retain(|_, (weak, _)| weak.strong_count() > 0);
    map.insert(key, (Arc::downgrade(db), state));
}

pub fn runtime_for(db: &Arc<Mutex<Connection>>) -> Option<IdentityRuntimeState> {
    let key = Arc::as_ptr(db) as usize;
    runtime_map()
        .lock()
        .unwrap()
        .get(&key)
        .map(|(_, state)| state.clone())
}

pub fn subscribe_reset(db: &Arc<Mutex<Connection>>) -> Option<watch::Receiver<u64>> {
    let key = Arc::as_ptr(db) as usize;
    runtime_map()
        .lock()
        .unwrap()
        .get(&key)
        .map(|(_, s)| s.reset_tx.subscribe())
}

pub fn is_reset_stopped(db: &Arc<Mutex<Connection>>) -> bool {
    let key = Arc::as_ptr(db) as usize;
    runtime_map()
        .lock()
        .unwrap()
        .get(&key)
        .is_some_and(|(_, s)| *s.reset_tx.borrow() > 0)
}

pub fn subscribe_and_check_reset(
    db: &Arc<Mutex<Connection>>,
    between: impl FnOnce(),
) -> (Option<watch::Receiver<u64>>, bool) {
    let rx = subscribe_reset(db);
    between();
    let stopped = is_reset_stopped(db);
    (rx, stopped)
}

pub fn update_runtime_after_reset(
    db: &Arc<Mutex<Connection>>,
    new_device_id: DeviceId,
    status_error: Option<String>,
) -> Option<IdentityRuntimeState> {
    let key = Arc::as_ptr(db) as usize;
    let mut map = runtime_map().lock().unwrap();
    if let Some((_, entry)) = map.get_mut(&key) {
        entry.recorded_device_id = Some(new_device_id);
        entry.status_error = status_error;
        let next_gen = *entry.reset_tx.borrow() + 1;
        entry.reset_tx.send_replace(next_gen);
        return Some(entry.clone());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::auth::GrantId;
    use crate::pairing::store;

    fn test_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(store::SCHEMA).unwrap();
        store::ensure_pairing_meta_device_id_column(&conn).unwrap();
        conn
    }

    #[test]
    fn t5_365_day_cert_and_same_key_renewal_keeps_device_id() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = test_db();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let outcome = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap();
        let creds = outcome.credentials.unwrap();
        let not_after = cert_not_after(&creds.cert_der).unwrap();
        let lifetime = not_after - now;
        assert!(
            (364..=366).contains(&lifetime.whole_days()),
            "expected ~365d cert, got {} days",
            lifetime.whole_days()
        );
        assert!(!cert_needs_renewal(&creds.cert_der, now + Duration::days(300)).unwrap());
        let near_expiry = now + Duration::days(340);
        assert!(cert_needs_renewal(&creds.cert_der, near_expiry).unwrap());

        let renewed =
            renew_cert_if_due(dir.path(), "mac-a", near_expiry, &LifecycleHooks::default())
                .unwrap()
                .expect("should renew within 30 days");
        assert_eq!(renewed.device_id, creds.device_id);
        assert_eq!(renewed.key_der, creds.key_der);
        let new_not_after = cert_not_after(&renewed.cert_der).unwrap();
        assert!(new_not_after > not_after + Duration::days(300));
    }

    #[test]
    fn t7_first_run_crash_orders_and_missing_bad_key_controls() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = test_db();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);

        // T7(c): write_key_error leaves no partial temp files
        let hooks = LifecycleHooks {
            fail_point: Some(Arc::new(|p| {
                if p == "write_key_error" {
                    Err("simulated ENOSPC".into())
                } else {
                    Ok(())
                }
            })),
        };
        let key_err =
            load_or_init_identity(dir.path(), &db, None, None, false, "mac-a", now, &hooks)
                .unwrap();
        assert!(key_err.credentials.is_none());
        assert!(key_err.status_error.is_some());
        let leftover: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftover.is_empty(), "temp files left behind: {leftover:?}");

        // Crash after fed.key written, before pairing_meta.device_id recorded
        let hooks = LifecycleHooks {
            fail_point: Some(Arc::new(|p| {
                if p == "after_key_before_record" {
                    Err("simulated crash".into())
                } else {
                    Ok(())
                }
            })),
        };
        assert!(
            load_or_init_identity(dir.path(), &db, None, None, false, "mac-a", now, &hooks)
                .is_err()
        );
        assert!(dir.path().join(KEY_FILENAME).exists());
        assert!(store::pairing_meta_device_id(&db).unwrap().is_none());

        // Write error during cert creation keeps local bus up (returns Ok with credentials: None)
        let write_hooks = LifecycleHooks {
            fail_point: Some(Arc::new(|p| {
                if p == "write_cert_error" {
                    Err("simulated disk error".into())
                } else {
                    Ok(())
                }
            })),
        };
        let cert_err = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &write_hooks,
        )
        .unwrap();
        assert!(cert_err.credentials.is_none());
        assert!(cert_err.status_error.is_some());
        let recorded = store::pairing_meta_device_id(&db).unwrap().unwrap();
        assert!(!dir.path().join(CERT_FILENAME).exists());

        // T7(a): next start re-derives fed.crt with same device_id
        let ok = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap();
        let creds = ok.credentials.unwrap();
        assert_eq!(creds.device_id, recorded);
        assert!(dir.path().join(CERT_FILENAME).exists());

        // T7(d): non-0600 fed.key -> local bus up / fed off, never silently chmods
        fs::set_permissions(
            dir.path().join(KEY_FILENAME),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let bad_mode = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap();
        assert!(bad_mode.credentials.is_none());
        assert!(bad_mode.status_error.as_deref().unwrap().contains("0600"));
        assert_eq!(
            fs::metadata(dir.path().join(KEY_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        fs::set_permissions(
            dir.path().join(KEY_FILENAME),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        // T7(e): mismatched fed.crt -> fed off
        let other_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let (other_cert, _, _) =
            sign_365_day_cert_from_key_pem(&other_kp.serialize_pem(), "other", now).unwrap();
        let saved_cert = fs::read_to_string(dir.path().join(CERT_FILENAME)).unwrap();
        fs::write(dir.path().join(CERT_FILENAME), other_cert).unwrap();
        let mismatch = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap();
        assert!(mismatch.credentials.is_none());
        assert!(mismatch
            .status_error
            .as_deref()
            .unwrap()
            .contains("does not match"));
        fs::write(dir.path().join(CERT_FILENAME), saved_cert).unwrap();

        // T7(f): missing fed.key with no grants -> fed off, no auto-reset
        fs::remove_file(dir.path().join(KEY_FILENAME)).unwrap();
        let missing = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap();
        assert!(missing.credentials.is_none());
        assert!(missing
            .status_error
            .as_deref()
            .unwrap()
            .contains("xmsg pair reset"));
        assert!(!dir.path().join(KEY_FILENAME).exists());
    }

    #[test]
    fn t7b_concurrent_starts_serialize_via_lock_to_one_keypair() {
        let dir = Arc::new(tempfile::tempdir().unwrap());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db_path = dir.path().join("xmsg.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(store::SCHEMA).unwrap();
            store::ensure_pairing_meta_device_id_column(&conn).unwrap();
        }
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let dir = dir.clone();
                let db_path = db_path.clone();
                std::thread::spawn(move || {
                    let conn = Connection::open(&db_path).unwrap();
                    load_or_init_identity(
                        dir.path(),
                        &conn,
                        None,
                        None,
                        false,
                        "mac-a",
                        now,
                        &LifecycleHooks::default(),
                    )
                    .unwrap()
                    .credentials
                    .unwrap()
                    .device_id
                })
            })
            .collect();
        let ids: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(
            ids.windows(2).all(|w| w[0] == w[1]),
            "concurrent starts minted different IDs: {ids:?}"
        );
    }

    #[test]
    fn t6_reset_crash_orders_preserve_blocks_and_removals() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = test_db();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let init = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();

        // Seed block and removal
        store::block_device(&db, &[7u8; 32], 100).unwrap();
        let gid: GrantId = [9u8; 16];
        db.execute(
            "INSERT INTO pairing_removed_grants (grant_id, removed_at) VALUES (?1, 100)",
            rusqlite::params![&gid[..]],
        )
        .unwrap();

        // 1. Crash after fed.key.pending before DB commit -> next start keeps old key and deletes pending
        let h1 = LifecycleHooks {
            fail_point: Some(Arc::new(|p| {
                if p == "reset_after_pending_before_db" {
                    Err("crash".into())
                } else {
                    Ok(())
                }
            })),
        };
        assert!(reset_managed_identity(
            dir.path(),
            &db,
            &IdentityManagement::Managed,
            Some(&init.device_id),
            "mac-a",
            now,
            &h1
        )
        .is_err());
        assert!(dir.path().join(PENDING_KEY_FILENAME).exists());
        let after1 = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();
        assert_eq!(after1.device_id, init.device_id);
        assert!(!dir.path().join(PENDING_KEY_FILENAME).exists());

        // 2. Crash after DB commit before rename -> next start finishes rename and preserves blocks/removals
        let h2 = LifecycleHooks {
            fail_point: Some(Arc::new(|p| {
                if p == "reset_after_db_before_rename" {
                    Err("crash".into())
                } else {
                    Ok(())
                }
            })),
        };
        let res2 = reset_managed_identity(
            dir.path(),
            &db,
            &IdentityManagement::Managed,
            Some(&init.device_id),
            "mac-a",
            now,
            &h2,
        )
        .unwrap();
        assert!(res2.credentials.is_none());
        assert!(res2.post_commit_error.is_some());
        assert!(dir.path().join(PENDING_KEY_FILENAME).exists());
        let after2 = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();
        assert_ne!(after2.device_id, init.device_id);
        assert!(!dir.path().join(PENDING_KEY_FILENAME).exists());
        let blk_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM pairing_device_blocks WHERE device_id = ?1",
                rusqlite::params![&[7u8; 32][..]],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(blk_count, 1);
        let rem_count: i64 = db
            .query_row("SELECT COUNT(*) FROM pairing_removed_grants", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(rem_count, 1);

        // External flags refusal
        assert!(reset_managed_identity(
            dir.path(),
            &db,
            &IdentityManagement::ExternalFlags,
            Some(&after2.device_id),
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .is_err());
    }

    #[test]
    fn t6b_reset_after_rename_before_cert_and_recovery_removes_old_cert_first() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = test_db();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let init = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();

        // 1) Crash after rename and before writing new fed.crt: old fed.crt must already be gone.
        let hooks = LifecycleHooks {
            fail_point: Some(Arc::new(|p| {
                if p == "reset_after_rename_before_cert" {
                    Err("simulated crash after rename".into())
                } else {
                    Ok(())
                }
            })),
        };
        let res_rename = reset_managed_identity(
            dir.path(),
            &db,
            &IdentityManagement::Managed,
            Some(&init.device_id),
            "mac-a",
            now,
            &hooks,
        )
        .unwrap();
        assert!(res_rename.credentials.is_none());
        assert!(res_rename.post_commit_error.is_some());
        assert!(
            !dir.path().join(CERT_FILENAME).exists(),
            "old fed.crt must be deleted before rename"
        );
        let recovered = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();
        assert_ne!(recovered.device_id, init.device_id);
        assert!(dir.path().join(CERT_FILENAME).exists());

        // 2) Recovery path: fed.key + fed.crt are old, fed.key.pending has committed new key.
        let new_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let new_pem = new_kp.serialize_pem();
        let new_id = device_id_from_key_pair(&new_kp);
        write_file_sync(
            &dir.path().join(PENDING_KEY_FILENAME),
            new_pem.as_bytes(),
            0o600,
        )
        .unwrap();
        store::reset_identity(&db, Some(&recovered.device_id), &new_id).unwrap();

        let after_recover = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();
        assert_eq!(after_recover.device_id, new_id);
        assert!(!dir.path().join(PENDING_KEY_FILENAME).exists());
        assert!(dir.path().join(CERT_FILENAME).exists());
    }

    #[test]
    fn t5b_renewal_failure_keeps_matching_cert_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = test_db();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let init = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();

        let near_expiry = now + Duration::days(340);
        let write_fail = LifecycleHooks {
            fail_point: Some(Arc::new(|p| {
                if p == "write_cert_error" {
                    Err("simulated unwritable cert".into())
                } else {
                    Ok(())
                }
            })),
        };
        let kept = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            near_expiry,
            &write_fail,
        )
        .unwrap()
        .credentials
        .expect("renewal failure must keep serving with matching current cert");
        assert_eq!(kept.cert_der, init.cert_der);
        assert_eq!(kept.device_id, init.device_id);

        // Retry without error succeeds and installs the renewed cert.
        let renewed = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            near_expiry,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();
        assert_eq!(renewed.device_id, init.device_id);
        assert_ne!(renewed.cert_der, init.cert_der);
    }

    #[test]
    fn t6c_reset_clears_pairing_alias_reservations() {
        let db = test_db();
        db.execute(
            "INSERT INTO pairing_alias_reservations (alias, intent_id, peer_id) VALUES ('bob', ?1, ?2)",
            rusqlite::params![&[7u8; 16][..], &[9u8; 32][..]],
        )
        .unwrap();
        store::set_pairing_meta_device_id(&db, &[1u8; 32]).unwrap();
        store::reset_identity(&db, Some(&[1u8; 32]), &[2u8; 32]).unwrap();
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM pairing_alias_reservations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn t7c_damaged_or_mismatched_cert_recovery_keeps_same_id() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = test_db();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let init = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();

        // Corrupt fed.crt while fed.key is intact.
        fs::write(dir.path().join(CERT_FILENAME), b"not-a-pem-cert").unwrap();
        let damaged = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap();
        assert!(damaged.credentials.is_none());
        let msg = damaged.status_error.unwrap();
        assert!(msg.contains("aside and restart"), "unexpected msg: {msg}");
        assert!(msg.contains("same ID"), "unexpected msg: {msg}");
        assert!(!msg.contains("pair reset"), "must not suggest reset: {msg}");

        // Move fed.crt aside and restart -> recreates fed.crt with same ID.
        fs::rename(
            dir.path().join(CERT_FILENAME),
            dir.path().join("fed.crt.bak"),
        )
        .unwrap();
        let recovered = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            false,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        )
        .unwrap()
        .credentials
        .unwrap();
        assert_eq!(recovered.device_id, init.device_id);
        assert!(dir.path().join(CERT_FILENAME).exists());
    }

    #[test]
    fn t7d_ca_enrolled_never_creates_managed_key() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = test_db();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let res = load_or_init_identity(
            dir.path(),
            &db,
            None,
            None,
            true,
            "mac-a",
            now,
            &LifecycleHooks::default(),
        );
        assert!(res.is_err());
        assert!(!dir.path().join(KEY_FILENAME).exists());
        assert!(!dir.path().join(CERT_FILENAME).exists());
    }

    #[test]
    fn t8_subscribe_before_check_catches_in_window_reset() {
        let db = Arc::new(Mutex::new(test_db()));
        let (reset_tx, _) = watch::channel(0_u64);
        register_runtime(
            &db,
            IdentityRuntimeState {
                state_root: PathBuf::from("/tmp/unused"),
                management: IdentityManagement::Managed,
                status_error: None,
                recorded_device_id: Some([1u8; 32]),
                bound_fed_addr: None,
                reset_tx,
                reloader: None,
                node_name: "mac-a".into(),
            },
        );
        let (_rx, stopped) = subscribe_and_check_reset(&db, || {
            update_runtime_after_reset(&db, [2u8; 32], None);
        });
        assert!(
            stopped,
            "reset in window between subscribe and check must be caught"
        );
    }

    #[test]
    fn t8b_a_new_database_never_inherits_a_freed_ones_reset() {
        for _ in 0..64 {
            let freed = Arc::new(Mutex::new(test_db()));
            let (reset_tx, _) = watch::channel(0_u64);
            register_runtime(
                &freed,
                IdentityRuntimeState {
                    state_root: PathBuf::from("/tmp/unused"),
                    management: IdentityManagement::Managed,
                    status_error: None,
                    recorded_device_id: Some([1u8; 32]),
                    bound_fed_addr: None,
                    reset_tx,
                    reloader: None,
                    node_name: "mac-a".into(),
                },
            );
            update_runtime_after_reset(&freed, [2u8; 32], None);
            assert!(is_reset_stopped(&freed));
            drop(freed);
            let fresh = Arc::new(Mutex::new(test_db()));
            assert!(!is_reset_stopped(&fresh));
            assert!(runtime_for(&fresh).is_none());
            assert!(subscribe_reset(&fresh).is_none());
        }
    }
}
