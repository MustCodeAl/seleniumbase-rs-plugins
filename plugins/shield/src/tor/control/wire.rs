//! Wire-level framing, encoding, and status parsers for Tor's control port protocol.

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// Control-port query error preserving I/O sources without leaking cookie or password bytes.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ControlError {
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cookie reader task failed: {0}")]
    TaskJoin(#[from] tokio::task::JoinError),
    #[error("{0}")]
    Message(String),
}

/// The longest line read from the control port.
const MAX_LINE: u64 = 4096;
/// The most lines in one reply.
const MAX_LINES: usize = 64;
/// The most bytes in one reply.
const MAX_REPLY_BYTES: usize = 16 * 1024;
/// Tor control-spec success status code.
pub(super) const STATUS_OK: u16 = 250;
/// Length of a control-port status code (`NNN`).
const STATUS_CODE_LEN: usize = 3;
/// Length of a control-port status prefix (`NNN` plus `-`, `+`, or space).
const STATUS_PREFIX_LEN: usize = 4;
/// Base used for hexadecimal encoding in control-port authentication messages.
const HEX_RADIX: u32 = 16;
/// Upper bound of Tor's bootstrap progress percentage.
const MAX_BOOTSTRAP_PROGRESS: u8 = 100;

/// A reply of the control port: the status code and the text of each line,
/// without the code and the separator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Reply {
    /// The three-digit status code.
    pub(super) status: u16,
    /// The lines of the reply. A data reply (`250+`) contributes its first
    /// line and then every data line.
    pub(super) lines: Vec<String>,
}

/// What `GETINFO status/bootstrap-phase` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bootstrap {
    /// `PROGRESS`, 0 to 100.
    pub(crate) progress: u8,
    /// `TAG`, such as `done` or `loading_descriptors`.
    pub(crate) tag: String,
    /// `SUMMARY`, if there is one.
    pub(crate) summary: String,
}

/// Reads one reply: lines `250-...` until a line `250 ...`, with data
/// replies (`250+...` and lines up to a single `.`). Every read is bounded.
pub(super) async fn read_reply<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Reply, ControlError> {
    let too_long = || ControlError::Message("a reply from the control port is too long".to_owned());
    let mut lines: Vec<String> = Vec::new();
    let mut status: Option<u16> = None;
    let mut bytes = 0usize;
    loop {
        let line = read_line(reader).await?;
        bytes += line.len();
        if lines.len() >= MAX_LINES || bytes > MAX_REPLY_BYTES {
            return Err(too_long());
        }
        let (code, separator, text) = split_status(&line).ok_or_else(|| {
            ControlError::Message("the control port sent a malformed reply line".to_owned())
        })?;
        if *status.get_or_insert(code) != code {
            return Err(ControlError::Message(
                "the status code changed in the middle of a reply from the control port".to_owned(),
            ));
        }
        lines.push(text.to_owned());
        match separator {
            b' ' => {
                return Ok(Reply {
                    status: code,
                    lines,
                });
            }
            b'+' => loop {
                let data = read_line(reader).await?;
                bytes += data.len();
                if lines.len() >= MAX_LINES || bytes > MAX_REPLY_BYTES {
                    return Err(too_long());
                }
                if data == "." {
                    break;
                }
                lines.push(data);
            },
            _ => {}
        }
    }
}

/// One line without its line end, at most [`MAX_LINE`] bytes long.
async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<String, ControlError> {
    let mut bytes = Vec::new();
    let read = (&mut *reader)
        .take(MAX_LINE)
        .read_until(b'\n', &mut bytes)
        .await
        .map_err(|source| ControlError::Io {
            context: "reading from the control port failed".to_owned(),
            source,
        })?;
    if read == 0 {
        return Err(ControlError::Message(
            "the control port closed the connection".to_owned(),
        ));
    }
    if bytes.last() != Some(&b'\n') {
        return Err(ControlError::Message(
            if u64::try_from(read).is_ok_and(|read| read >= MAX_LINE) {
                "a line from the control port is too long".to_owned()
            } else {
                "the control port closed the connection in the middle of a line".to_owned()
            },
        ));
    }
    bytes.pop();
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    String::from_utf8(bytes).map_err(|_| {
        ControlError::Message("the control port sent a line that is not UTF-8".to_owned())
    })
}

/// Splits `250-text` into the code, the separator (`-`, `+` or a space) and the text.
fn split_status(line: &str) -> Option<(u16, u8, &str)> {
    let bytes = line.as_bytes();
    if bytes.len() < STATUS_PREFIX_LEN || !bytes[..STATUS_CODE_LEN].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let separator = bytes[STATUS_CODE_LEN];
    if !matches!(separator, b' ' | b'-' | b'+') {
        return None;
    }
    // The first four bytes are ASCII, so these are character boundaries.
    Some((
        line[..STATUS_CODE_LEN].parse().ok()?,
        separator,
        &line[STATUS_PREFIX_LEN..],
    ))
}

/// Lower-case hexadecimal.
pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The bytes of a hexadecimal string, or `None` if it is not one.
pub(super) fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() & 1 == 1 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], HEX_RADIX).ok())
        .collect()
}

/// `password` as a control-port `QuotedString`: in double quotes, with `\` and
/// `"` escaped. A line break cannot be sent and is refused.
pub(super) fn quote(password: &str) -> Result<String, ControlError> {
    if password.contains(['\r', '\n']) {
        return Err(ControlError::Message(
            "the control password contains a line break, which the control port cannot take"
                .to_owned(),
        ));
    }
    let mut quoted = String::with_capacity(password.len() + 2);
    quoted.push('"');
    for character in password.chars() {
        if matches!(character, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    Ok(quoted)
}

/// The methods of the `AUTH METHODS=...` line of a PROTOCOLINFO reply.
pub(super) fn auth_methods(reply: &Reply) -> Vec<String> {
    reply
        .lines
        .iter()
        .find_map(|line| {
            let fields = line.strip_prefix("AUTH ")?;
            let methods = fields
                .split(' ')
                .find_map(|field| field.strip_prefix("METHODS="))?;
            Some(
                methods
                    .split(',')
                    .filter(|method| !method.is_empty())
                    .map(str::to_owned)
                    .collect(),
            )
        })
        .unwrap_or_default()
}

/// The fields of the value of `status/bootstrap-phase`, such as
/// `NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"`.
pub(super) fn parse_bootstrap(value: &str) -> Option<Bootstrap> {
    let fields = fields(value);
    let get = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    get("BOOTSTRAP")?;
    let progress: u8 = get("PROGRESS")?
        .parse()
        .ok()
        .filter(|progress| *progress <= MAX_BOOTSTRAP_PROGRESS)?;
    Some(Bootstrap {
        progress,
        tag: get("TAG").unwrap_or_default().to_owned(),
        summary: get("SUMMARY").unwrap_or_default().to_owned(),
    })
}

/// The `KEY=value` fields of a status line. A value may be a quoted string
/// with `\` escapes. A word without `=` is a field with an empty value.
pub(super) fn fields(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.next_if_eq(&' ').is_some() {}
        let mut key = String::new();
        while let Some(&character) = chars.peek() {
            if character == '=' || character == ' ' {
                break;
            }
            key.push(character);
            chars.next();
        }
        if key.is_empty() {
            return out;
        }
        let mut value = String::new();
        if chars.next_if_eq(&'=').is_some() {
            if chars.next_if_eq(&'"').is_some() {
                while let Some(character) = chars.next() {
                    match character {
                        '\\' => value.extend(chars.next()),
                        '"' => break,
                        other => value.push(other),
                    }
                }
            } else {
                while let Some(&character) = chars.peek() {
                    if character == ' ' {
                        break;
                    }
                    value.push(character);
                    chars.next();
                }
            }
        }
        out.push((key, value));
    }
}
