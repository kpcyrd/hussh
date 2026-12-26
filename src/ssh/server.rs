use crate::errors::*;
use crate::shared::Shared;
use crate::ssh::session::SshSession;
use russh::{MethodKind, MethodSet, SshId, keys::PrivateKey, server::*};
use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::time::Duration;

const SERVER_ID: &str = "SSH-2.0-flowers-are-blooming-in-antarctica";

pub struct SshServer {
    shared: Arc<Shared>,
}

impl SshServer {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    pub async fn run(&mut self, keys: Vec<PrivateKey>, bind: SocketAddr) -> Result<()> {
        let config = self.shared.config();
        let mut russh = russh::server::Config::default();

        // Set host keys
        russh.keys = keys;

        // Replace the standard SSH banner if one is configured
        russh.server_id = SshId::Standard(
            config
                .honeypot
                .spoof_server_id
                .clone()
                .map(Cow::Owned)
                .unwrap_or(Cow::Borrowed(SERVER_ID)),
        );

        // Make incorrect claims about password authentication if configured to do so
        russh.methods = MethodSet::from(if config.honeypot.bait_password_bruteforce {
            [MethodKind::Password, MethodKind::PublicKey].as_slice()
        } else {
            [MethodKind::PublicKey].as_slice()
        });

        // More russh configuration
        russh.auth_rejection_time = Duration::from_millis(250);
        russh.auth_rejection_time_initial = Some(Duration::from_secs(0));
        russh.nodelay = true;
        /*
        russh.keepalive_interval = Some(KEEPALIVE_INTERVAL);
        russh.keepalive_max = KEEPALIVE_MAX as usize;
        */

        info!("Starting SSH server on {bind}");
        let socket = TcpListener::bind(bind)
            .await
            .context("Failed to bind to address")?;
        self.run_on_socket(Arc::new(russh), &socket)
            .await
            .context("SSH server has crashed")?;
        bail!("SSH server has stopped unexpectedly")
    }
}

impl Server for SshServer {
    type Handler = SshSession;

    fn new_client(&mut self, addr: Option<SocketAddr>) -> Self::Handler {
        SshSession::new(addr, self.shared.clone())
    }
}
