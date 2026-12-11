use crate::errors::*;
use russh::keys::{Algorithm, HashAlg, PrivateKey, ssh_key::LineEnding};
use std::io::ErrorKind;
use std::path::Path;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

const ED25519_FILE_NAME: &str = "sshd.ed25519.key";
const MLDSA44_ED25519_FILE_NAME: &str = "sshd.mldsa44-ed25519.key";
const LEGACY_ED25519_FILE_NAME: &str = "sshd.key";

pub const DEFAULT_ALGORITHM: Algorithm = Algorithm::MlDsa44Ed25519;

pub fn keygen(algo: &Algorithm) -> Result<PrivateKey> {
    let privkey = PrivateKey::random(&mut rand::rng(), algo.clone())?;
    let pubkey = privkey.public_key();

    let fp = pubkey.fingerprint(HashAlg::Sha256);
    info!("Generated {} key: {fp}", algo.as_str());

    Ok(privkey)
}

pub fn keygen_str(algo: &Algorithm) -> Result<Zeroizing<String>> {
    let privkey = keygen(algo)?;
    let privkey = privkey.to_openssh(LineEnding::LF)?;
    Ok(privkey)
}

fn privkey_str(privkey: &PrivateKey) -> Result<Zeroizing<String>> {
    let privkey = privkey.to_openssh(LineEnding::LF)?;
    Ok(privkey)
}

pub async fn init_from_directory(path: &Path) -> Result<Vec<PrivateKey>> {
    let mldsa44_ed25519 = path.join(MLDSA44_ED25519_FILE_NAME);
    let ed25519 = path.join(ED25519_FILE_NAME);

    // Migrate old legacy path
    if fs::metadata(&ed25519).await.is_err() {
        fs::rename(&path.join(LEGACY_ED25519_FILE_NAME), &ed25519)
            .await
            .ok();
    }

    let mldsa44_ed25519 = init_from_file_path(&mldsa44_ed25519, &Algorithm::MlDsa44Ed25519).await?;
    let ed25519 = init_from_file_path(&ed25519, &Algorithm::Ed25519).await?;

    Ok(vec![mldsa44_ed25519, ed25519])
}

async fn init_from_file_path(path: &Path, algo: &Algorithm) -> Result<PrivateKey> {
    debug!("Loading ssh private key from: {path:?}");
    match fs::read_to_string(path).await {
        Ok(buf) => {
            let key = PrivateKey::from_openssh(buf)
                .with_context(|| format!("Failed to parse ssh private key: {path:?}"))?;
            let pk = key.public_key();
            let fp = pk.fingerprint(HashAlg::Sha256);
            info!("Loaded {} key: {fp}", pk.algorithm().as_str());
            Ok(key)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            debug!("No existing ssh key, generating one");
            let key = keygen(algo)?;
            let mut opt = fs::OpenOptions::new();
            opt.create_new(true).write(true);

            #[cfg(unix)]
            {
                opt.mode(0o600);
            }

            let mut file = opt
                .open(&path)
                .await
                .with_context(|| format!("Failed to create ssh private key file: {path:?}"))?;
            file.write_all(privkey_str(&key)?.as_bytes())
                .await
                .with_context(|| format!("Failed to write ssh private key file: {path:?}"))?;
            Ok(key)
        }
        Err(err) => Err(err).with_context(|| format!("Failed to load ssh private key: {path:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keygen_ed25519() {
        keygen(&Algorithm::Ed25519).unwrap();
    }

    #[test]
    fn test_keygen_mldsa44_ed25519() {
        keygen(&Algorithm::MlDsa44Ed25519).unwrap();
    }
}
