//! A small client for Tor's control port (control-spec): authenticate, then
//! read `status/bootstrap-phase`. Nothing else is ever sent: the plugin does
//! not change Tor's configuration and has no new-identity call.
//!
//! Authentication is `SAFECOOKIE` (the cookie file proves itself to the control
//! port and the control port proves itself back, so a fake listener on the
//! port learns nothing) or `HASHEDPASSWORD` (the password comes from an
//! environment variable). The raw `COOKIE` method is not used: it sends the
//! cookie itself to whoever listens.

#[cfg(test)]
mod tests;
mod wire;

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::config::ControlAuth;

pub(crate) use wire::{Bootstrap, ControlError};
use wire::{
    Reply, STATUS_OK, auth_methods, fields, hex, parse_bootstrap, quote, read_reply, unhex,
};

/// How long the whole conversation may take.
const CONVERSATION_TIMEOUT: Duration = Duration::from_secs(5);
/// The key of the `SERVERHASH` (control-spec, `AUTHCHALLENGE`).
const SERVER_HASH_KEY: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
/// The key of the hash the controller sends in `AUTHENTICATE`.
const CLIENT_HASH_KEY: &[u8] = b"Tor safe cookie authentication controller-to-server hash";
/// Tor's authentication cookies are 32 bytes long, and a controller must not
/// use a file of another length.
const COOKIE_LENGTH: usize = 32;
/// Byte length of SAFECOOKIE nonces and SHA-256 HMAC digests.
const CHALLENGE_FIELD_LEN: usize = COOKIE_LENGTH;

/// Where a password is read from. The process environment in the plugin;
/// a closure in the tests.
pub(crate) type Env<'a> = &'a (dyn Fn(&str) -> Option<String> + Sync);

/// Connects to the control port, authenticates as `auth` says and returns the
/// bootstrap phase. The whole conversation takes at most five seconds. The
/// error is a message for the user, without the password or the cookie.
pub(crate) async fn bootstrap_status(
    control: SocketAddr,
    auth: &ControlAuth,
    env: Env<'_>,
) -> Result<Bootstrap, ControlError> {
    // Load the secret first so missing credentials fail before opening a socket to the control port.
    let secret = Secret::load(auth, env).await?;
    tokio::time::timeout(CONVERSATION_TIMEOUT, converse(control, &secret))
        .await
        .map_err(|_| {
            ControlError::Message(format!(
                "the control port at {control} did not answer within {} seconds",
                CONVERSATION_TIMEOUT.as_secs()
            ))
        })?
}

/// What proves the plugin to the control port.
enum Secret {
    /// The contents of the cookie file, 32 bytes, and the file's path.
    Cookie(Vec<u8>, String),
    /// The control password.
    Password(String),
}

impl Secret {
    async fn load(auth: &ControlAuth, env: Env<'_>) -> Result<Self, ControlError> {
        match (&auth.cookie_path, &auth.password_env) {
            (Some(path), None) => {
                let owned_path = path.clone();
                let cookie =
                    tokio::task::spawn_blocking(move || read_cookie(&owned_path)).await??;
                Ok(Self::Cookie(cookie, path.display().to_string()))
            }
            (None, Some(name)) => env(name)
                .filter(|password| !password.is_empty())
                .map(Self::Password)
                .ok_or_else(|| {
                    ControlError::Message(format!(
                        "`control_auth.password_env` names the environment variable {name}, \
                         which is not set or is empty"
                    ))
                }),
            _ => Err(ControlError::Message(
                "`control_auth` must name exactly one of `cookie_path` and `password_env`"
                    .to_owned(),
            )),
        }
    }
}

/// The cookie file's contents: exactly 32 bytes, read without trusting its size.
fn read_cookie(path: &Path) -> Result<Vec<u8>, ControlError> {
    let file = std::fs::File::open(path).map_err(|source| ControlError::Io {
        context: format!("cannot read the cookie file {}", path.display()),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(COOKIE_LENGTH).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| ControlError::Io {
            context: format!("cannot read the cookie file {}", path.display()),
            source,
        })?;
    if bytes.len() != COOKIE_LENGTH {
        return Err(ControlError::Message(format!(
            "the cookie file {} must hold exactly {COOKIE_LENGTH} bytes, as Tor's authentication \
             cookie does",
            path.display()
        )));
    }
    Ok(bytes)
}

type Connection = BufReader<TcpStream>;

async fn converse(control: SocketAddr, secret: &Secret) -> Result<Bootstrap, ControlError> {
    let stream = TcpStream::connect(control)
        .await
        .map_err(|source| ControlError::Io {
            context: format!("cannot reach the control port at {control}"),
            source,
        })?;
    let _ = stream.set_nodelay(true);
    let mut connection = BufReader::new(stream);
    let info = command(&mut connection, "PROTOCOLINFO 1").await?;
    if info.status != STATUS_OK {
        return Err(refused("PROTOCOLINFO", &info));
    }
    let methods = auth_methods(&info);
    match secret {
        Secret::Cookie(cookie, path) => {
            safe_cookie(&mut connection, &methods, cookie, path, control).await?;
        }
        Secret::Password(password) => {
            password_login(&mut connection, &methods, password, control).await?;
        }
    }
    let phase = command(&mut connection, "GETINFO status/bootstrap-phase").await?;
    if phase.status != STATUS_OK {
        return Err(refused("`GETINFO status/bootstrap-phase`", &phase));
    }
    let bootstrap = phase
        .lines
        .iter()
        .find_map(|line| line.strip_prefix("status/bootstrap-phase="))
        .and_then(parse_bootstrap)
        .ok_or_else(|| {
            ControlError::Message("the control port answered `GETINFO status/bootstrap-phase` with something that is \
             not a bootstrap status".to_owned())
        })?;
    // Say goodbye and wait for the answer, so that the port sees the end of the conversation.
    if command(&mut connection, "QUIT").await.is_err() {
        // Best-effort teardown after bootstrap status was already read.
    }
    Ok(bootstrap)
}

/// Sends one command line and reads its reply.
async fn command(connection: &mut Connection, line: &str) -> Result<Reply, ControlError> {
    connection
        .get_mut()
        .write_all(format!("{line}\r\n").as_bytes())
        .await
        .map_err(|source| ControlError::Io {
            context: "writing to the control port failed".to_owned(),
            source,
        })?;
    read_reply(connection).await
}

/// The error for a command that did not get `250`.
fn refused(what: &str, reply: &Reply) -> ControlError {
    ControlError::Message(format!(
        "the control port refused {what}: {} {}",
        reply.status,
        reply.lines.first().map_or("", String::as_str)
    ))
}

/// `SAFECOOKIE`: the control port proves that it knows the cookie before the
/// plugin proves the same, so a fake listener on the port learns nothing.
async fn safe_cookie(
    connection: &mut Connection,
    methods: &[String],
    cookie: &[u8],
    path: &str,
    control: SocketAddr,
) -> Result<(), ControlError> {
    if !methods.iter().any(|method| method == "SAFECOOKIE") {
        return Err(ControlError::Message(format!(
            "the control port at {control} does not offer SAFECOOKIE (it offers: {}); the \
             plugin never sends the raw cookie, because whatever listens on the port would keep it",
            methods.join(", ")
        )));
    }
    let mut client_nonce = [0u8; CHALLENGE_FIELD_LEN];
    SystemRandom::new().fill(&mut client_nonce).map_err(|_| {
        ControlError::Message("the system random number generator failed".to_owned())
    })?;
    let challenge = command(
        connection,
        &format!("AUTHCHALLENGE SAFECOOKIE {}", hex(&client_nonce)),
    )
    .await?;
    if challenge.status != STATUS_OK {
        return Err(refused("AUTHCHALLENGE", &challenge));
    }
    let malformed = || {
        ControlError::Message("the control port sent a malformed AUTHCHALLENGE reply".to_owned())
    };
    let fields = fields(
        challenge
            .lines
            .first()
            .and_then(|line| line.strip_prefix("AUTHCHALLENGE "))
            .ok_or_else(malformed)?,
    );
    let field = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .and_then(|(_, value)| unhex(value))
            .filter(|bytes| bytes.len() == CHALLENGE_FIELD_LEN)
    };
    let server_hash = field("SERVERHASH").ok_or_else(malformed)?;
    let server_nonce = field("SERVERNONCE").ok_or_else(malformed)?;

    let message = [cookie, &client_nonce, &server_nonce].concat();
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, SERVER_HASH_KEY),
        &message,
        &server_hash,
    )
    .map_err(|_| {
        ControlError::Message(format!(
            "the SERVERHASH of the control port at {control} does not match the cookie in {path}: \
             either that file is not the cookie Tor uses, or what answers on the port does not \
             know the cookie; not authenticating"
        ))
    })?;
    let client_hash = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, CLIENT_HASH_KEY),
        &message,
    );
    let reply = command(
        connection,
        &format!("AUTHENTICATE {}", hex(client_hash.as_ref())),
    )
    .await?;
    if reply.status == STATUS_OK {
        Ok(())
    } else {
        Err(refused("the authentication", &reply))
    }
}

/// `HASHEDPASSWORD`: the password is sent in a quoted string. It stays on this
/// machine: the control port is a loopback address.
async fn password_login(
    connection: &mut Connection,
    methods: &[String],
    password: &str,
    control: SocketAddr,
) -> Result<(), ControlError> {
    if !methods.iter().any(|method| method == "HASHEDPASSWORD") {
        return Err(ControlError::Message(format!(
            "the control port at {control} does not offer HASHEDPASSWORD (it offers: {})",
            methods.join(", ")
        )));
    }
    let reply = command(connection, &format!("AUTHENTICATE {}", quote(password)?)).await?;
    if reply.status == STATUS_OK {
        Ok(())
    } else {
        Err(refused("the password", &reply))
    }
}
