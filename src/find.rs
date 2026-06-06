// Copyright 2025 Julio Merino.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are permitted
// provided that the following conditions are met:
//
// * Redistributions of source code must retain the above copyright notice, this list of conditions
//   and the following disclaimer.
// * Redistributions in binary form must reproduce the above copyright notice, this list of
//   conditions and the following disclaimer in the documentation and/or other materials provided with
//   the distribution.
// * Neither the name of ssh-agent-switcher nor the names of its contributors may be used to endorse
//   or promote products derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
// FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY
// WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! Utilities to find the correct SSH agent socket.

use log::{debug, info, trace};
use std::io::{ErrorKind, Result};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;
use std::{fs, path::PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// SSH agent protocol message numbers (see draft-miller-ssh-agent).
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;

/// Maximum time to wait for an agent to answer our liveness probe.
///
/// A forwarded agent socket whose underlying SSH connection has died (because the client device
/// slept, dropped off the network, or disconnected uncleanly) still accepts `connect()` but never
/// answers.  A successful connection is therefore not enough to consider an agent usable.  We bound
/// the probe so that such a dead socket is skipped quickly rather than stalling every client, given
/// that connections are served sequentially.  The timeout is generous enough not to discard a live
/// agent reachable over a slow link.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Upper bound on the identities-answer length we are willing to read while probing, to avoid
/// trusting a bogus length from a misbehaving peer.  Real answers are far smaller than this.
const MAX_PROBE_RESPONSE_LEN: u32 = 256 * 1024;

/// Syntactic sugar to instantiate an error.
#[macro_export]
macro_rules! error {
    ( $kind:expr, $text:expr ) => {
        std::io::Error::new($kind, $text)
    };

    ( $kind:expr, $fmt:literal $(, $args:expr)+ ) => {
        std::io::Error::new($kind, format!($fmt $(, $args)+))
    };
}

/// Verifies that the agent behind an already-connected `socket` is actually responsive.
///
/// Connecting to a forwarded agent socket succeeds even when the SSH connection that backs it has
/// died, so we must confirm liveness by exchanging a real message.  We issue a `REQUEST_IDENTITIES`
/// request and require a well-formed `IDENTITIES_ANSWER` in return.  This is a complete,
/// side-effect-free agent transaction: the SSH agent protocol handles each request independently,
/// so consuming one identities listing here does not disturb the requests that the real client will
/// issue once we start proxying.  We fully drain the response so that the socket is left clean for
/// `copy_bidirectional`.
async fn probe_alive(socket: &mut UnixStream) -> Result<()> {
    // A request is a uint32 length followed by that many payload bytes; here the payload is the
    // single REQUEST_IDENTITIES message number.
    let request = [0u8, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES];
    socket
        .write_all(&request)
        .await
        .map_err(|e| error!(e.kind(), "Failed to send liveness probe: {}", e))?;

    let mut len_buf = [0u8; 4];
    socket
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| error!(e.kind(), "Failed to read probe response length: {}", e))?;
    let len = u32::from_be_bytes(len_buf);
    if len == 0 || len > MAX_PROBE_RESPONSE_LEN {
        return Err(error!(ErrorKind::InvalidData, "Implausible probe response length: {}", len));
    }

    // Drain the whole response so the stream is left clean for the client's own traffic.
    let mut response = vec![0u8; len as usize];
    socket
        .read_exact(&mut response)
        .await
        .map_err(|e| error!(e.kind(), "Failed to read probe response body: {}", e))?;

    if response[0] != SSH_AGENT_IDENTITIES_ANSWER {
        return Err(error!(
            ErrorKind::InvalidData,
            "Unexpected probe response type: {}", response[0]
        ));
    }

    Ok(())
}

/// Attempts to open the socket `path`.
async fn try_open(path: &Path) -> Result<UnixStream> {
    let name = path.file_name().expect(
        "The path comes from joining a directory to one of its entries, so it must have a name",
    );
    let name = match name.to_str() {
        Some(name) => name,
        None => return Err(error!(ErrorKind::InvalidInput, "Invalid socket path")),
    };

    let is_pre_openssh_10_1 = name.starts_with("agent.");
    let is_openssh_10_1 = name.contains(".sshd.");
    if !is_pre_openssh_10_1 && !is_openssh_10_1 {
        return Err(error!(
            ErrorKind::InvalidInput,
            "Socket name in does not start with 'agent.' or does not contain '.sshd.'"
        ));
    }

    let metadata =
        fs::metadata(path).map_err(|e| error!(e.kind(), "Failed to get metadata: {}", e))?;

    if (metadata.mode() & libc::S_IFSOCK as u32) == 0 {
        return Err(error!(ErrorKind::InvalidInput, "Path is not a socket"));
    }

    let mut socket = UnixStream::connect(&path)
        .await
        .map_err(|e| error!(e.kind(), "Cannot connect to socket: {}", e))?;

    // Connecting is not sufficient: a forwarded socket left behind by a dead SSH connection accepts
    // the connection but never answers.  Probe the agent and skip it if it does not respond in time.
    match timeout(PROBE_TIMEOUT, probe_alive(&mut socket)).await {
        Ok(Ok(())) => Ok(socket),
        Ok(Err(e)) => Err(error!(e.kind(), "Agent is not responsive: {}", e)),
        Err(_elapsed) => Err(error!(
            ErrorKind::TimedOut,
            "Agent did not respond to liveness probe within {:?}", PROBE_TIMEOUT
        )),
    }
}

/// Scans the contents of `dir`, which should point to a session directory created by sshd, looks
/// for a valid socket, opens it, and returns the connection to the agent.
///
/// This tries all possible files in search for a socket and only returns an error if no valid
/// and alive candidate can be found.
async fn find_in_subdir(dir: &Path) -> Option<UnixStream> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            debug!("Failed to read directory entries in {}: {}", dir.display(), e);
            return None;
        }
    };

    let mut candidates = vec![];
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                debug!("Failed to read directory entry in {}: {}", dir.display(), e);
                continue;
            }
        };

        let candidate = entry.path();
        candidates.push(candidate);
    }

    // The sorting is unnecessary but it helps with testing certain conditions.
    candidates.sort();

    for candidate in candidates {
        let socket = match try_open(&candidate).await {
            Ok(socket) => socket,
            Err(e) => {
                trace!("Ignoring candidate socket {}: {}", candidate.display(), e);
                continue;
            }
        };

        info!("Successfully opened socket at {}", candidate.display());
        return Some(socket);
    }

    debug!("No socket in directory {}", dir.display());
    None
}

/// Scans the contents of `dir`, which should point to one of the directories where sshd places the
/// session directories for forwarded agents, looks for a valid connection to an agent, opens the
/// agent's socket, and returns the connection to the agent.
async fn try_shared_subdir(dir: &Path, uid: libc::uid_t) -> Result<UnixStream> {
    // It is tempting to use the *at family of system calls to avoid races when checking for
    // file metadata before opening the socket... but there is no guarantee that the sshd
    // instance will be present at all even after we open the socket, so the races don't
    // matter.  Also note that these checks are not meant to protect us against anything in
    // terms of security: they are merely to keep things speedy and nice.

    let name = dir.file_name().expect(
            "The candidate path comes from joining a directory to one of its entries, so it must have a name");
    let name = match name.to_str() {
        Some(name) => name,
        None => return Err(error!(ErrorKind::InvalidInput, "Invalid file name")),
    };

    if !name.starts_with("ssh-") {
        return Err(error!(ErrorKind::InvalidInput, "Basename does not start with 'ssh-'"));
    }

    let metadata = fs::metadata(dir).map_err(|e| error!(e.kind(), "Stat failed: {}", e))?;

    if metadata.uid() != uid {
        return Err(error!(
            ErrorKind::InvalidInput,
            "{} is owned by {}, not the current user {}",
            dir.display(),
            metadata.uid(),
            uid
        ));
    }

    match find_in_subdir(dir).await {
        Some(socket) => Ok(socket),
        None => Err(error!(ErrorKind::NotFound, "No socket in subdirectory")),
    }
}

/// Scans the contents of `dir`, which should point to the directory where sshd places the session
/// directories for forwarded agents, looks for a valid connection to an agent, opens the agent's
/// socket, and returns the connection to the agent.
///
/// This tries all possible directories in search for a socket and only returns an error if no valid
/// and alive candidate can be found.
async fn find_in_shared_dir(dir: &Path, our_uid: libc::uid_t) -> Option<UnixStream> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            debug!("Failed to read directory entries in {}: {}", dir.display(), e);
            return None;
        }
    };

    let mut subdirs = vec![];
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                debug!("Failed to read directory entry in {}: {}", dir.display(), e);
                continue;
            }
        };
        let path = entry.path();

        match entry.file_type() {
            Ok(file_type) if file_type.is_dir() => (),
            Ok(_file_type) => {
                trace!("Ignoring {}: not a directory", path.display());
                continue;
            }
            Err(e) => {
                trace!("Ignoring {}: {}", path.display(), e);
                continue;
            }
        };

        subdirs.push(path);
    }

    // The sorting is unnecessary but it helps with testing certain conditions.
    subdirs.sort();

    for subdir in subdirs {
        let socket = match try_shared_subdir(&subdir, our_uid).await {
            Ok(socket) => socket,
            Err(e) => {
                trace!("Ignoring {}: {}", subdir.display(), e);
                continue;
            }
        };

        return Some(socket);
    }

    debug!("No socket in directory: {}", dir.display());
    None
}

/// Scans the contents of `dirs`, which should point to one or more session directories created
/// by sshd, looks for a valid socket, opens it, and returns the connection to the agent.
///
/// This tries all possible files in search for a socket and only returns an error if no valid
/// and alive candidate can be found.
pub(super) async fn find_socket(
    dirs: &[PathBuf],
    home: Option<&Path>,
    uid: libc::uid_t,
) -> Option<UnixStream> {
    for dir in dirs {
        if let Some(home) = home
            && dir.starts_with(home)
        {
            debug!("Looking for an agent socket in {} with HOME naming scheme", dir.display());
            if let Some(socket) = find_in_subdir(dir).await {
                return Some(socket);
            }
        }

        debug!("Looking for an agent socket in {} subdirs", dir.display());
        if let Some(socket) = find_in_shared_dir(dir, uid).await {
            return Some(socket);
        }
    }

    None
}
