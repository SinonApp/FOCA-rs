//! Unix mbox mail archives (`.mbox`): splits `From ` message boundaries up to a bounded
//! count and delegates each RFC 5322 message to [`Ctx::attach_child`].

use foca_core::{Attachment, DocFormat, Metadata};

use crate::util::truncate;
use crate::{Ctx, MAX_CHILDREN, MetaError};

const MAX_MBOX_MESSAGES: usize = 64;

/// Returns `true` when `head` looks like a Unix mbox stream.
pub(crate) fn looks_like_mbox(head: &str, ext: &str) -> bool {
    let trimmed = head.trim_start_matches('\u{feff}');
    if !trimmed.starts_with("From ") {
        return false;
    }
    ext == "mbox"
        || trimmed.contains("\nFrom:")
        || trimmed.contains("\nSubject:")
        || trimmed.contains("\r\nFrom:")
        || trimmed.contains("\r\nSubject:")
}

pub(crate) fn extract(b: &[u8], ctx: &Ctx) -> Result<Metadata, MetaError> {
    crate::guard("mbox", || extract_inner(b, ctx))
}

fn extract_inner(b: &[u8], ctx: &Ctx) -> Result<Metadata, MetaError> {
    if !b.starts_with(b"From ") {
        return Err(MetaError::malformed("mbox", "missing mbox 'From ' header"));
    }
    let mut meta = Metadata::new(DocFormat::Mbox);
    let slices = split_messages(b);
    meta.stats.insert("messages".into(), slices.len() as u64);

    for (i, msg) in slices.into_iter().take(MAX_MBOX_MESSAGES).enumerate() {
        let name = format!("message-{}.eml", i + 1);
        if meta.attachments.len() < MAX_MBOX_MESSAGES {
            meta.attachments.push(Attachment {
                name: name.clone(),
                size: Some(msg.len() as u64),
                mime: Some("message/rfc822".into()),
            });
        }
        if ctx.can_descend() && meta.embedded.len() < MAX_CHILDREN && !msg.is_empty() {
            ctx.attach_child(&mut meta, msg, &name, &truncate(&name, 128))?;
        }
    }
    Ok(meta)
}

fn split_messages(b: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut line_start = 0usize;
    let mut msg_start: Option<usize> = None;

    while line_start < b.len() && out.len() < MAX_MBOX_MESSAGES {
        let line_end = b[line_start..]
            .iter()
            .position(|&c| c == b'\n')
            .map(|p| line_start + p + 1)
            .unwrap_or(b.len());
        let line = &b[line_start..line_end];
        if line.starts_with(b"From ") {
            if let Some(ms) = msg_start {
                if line_start > ms {
                    out.push(&b[ms..line_start]);
                }
            }
            msg_start = Some(line_end);
        }
        line_start = line_end;
    }
    if let Some(ms) = msg_start {
        if b.len() > ms && out.len() < MAX_MBOX_MESSAGES {
            out.push(&b[ms..]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_mbox_into_eml_children() {
        let data = b"From alice@corp.test Mon Nov 28 10:00:00 2026\nFrom: Alice <alice@corp.test>\nTo: bob@corp.test\nSubject: First\n\nHello Bob\nFrom bob@corp.test Mon Nov 28 11:00:00 2026\nFrom: Bob <bob@corp.test>\nTo: alice@corp.test\nSubject: Second\n\nHi Alice\n";
        let m = crate::extract(data, Some("archive.mbox"), &crate::Limits::default()).unwrap();
        assert_eq!(m.format, DocFormat::Mbox);
        assert_eq!(m.stats.get("messages").copied(), Some(2));
        assert_eq!(m.embedded.len(), 2);
        assert_eq!(m.embedded[0].metadata.format, DocFormat::Eml);
        assert_eq!(m.embedded[1].metadata.format, DocFormat::Eml);
        assert_eq!(m.embedded[0].metadata.title.as_deref(), Some("First"));
        assert_eq!(m.embedded[1].metadata.title.as_deref(), Some("Second"));
    }
}
