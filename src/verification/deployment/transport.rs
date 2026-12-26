//! Public HTTPS only. Never borrow the user's authenticated gh session for observation.
use super::{State, io};
use crate::verification::sigstore::{Limits, run_process};
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const BODY_LIMIT: usize = 1024 * 1024;
const HEADER_LIMIT: usize = 65536;

fn request(url: &str) -> Command {
    let mut command = Command::new("/usr/bin/curl");
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .args([
            "--disable", // First: no curlrc, including redirects or credentials.
            "--silent",
            "--globoff",
            "--proto",
            "=https",
            "--include",
            "--max-time",
            "15",
            "--header",
            "Accept: application/vnd.github+json",
            "--header",
            "X-GitHub-Api-Version: 2026-03-10",
            "--url",
            url,
        ]);
    command
}

/// Only the fixed paths constructed by this module's parent reach the transport.
pub(super) fn get(
    repository: &str,
    route: &str,
    deadline: Instant,
    budget: &mut usize,
) -> super::Response {
    if *budget == 0 {
        return Err(State::Error);
    }
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(State::Error)?;
    let command = request(&format!("https://api.github.com/repos/{repository}{route}"));
    let bytes = run_process(
        command,
        Limits {
            timeout: remaining.min(Duration::from_secs(15)),
            stdout: (*budget).min(HEADER_LIMIT + BODY_LIMIT),
            stderr: 65536,
        },
    )
    .map_err(|_| State::Error)?;
    *budget -= bytes.len();
    response(&bytes)
}

fn response(bytes: &[u8]) -> super::Response {
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(State::Error)?;
    let body = &bytes[split + 4..];
    if split > HEADER_LIMIT || body.len() > BODY_LIMIT {
        return Err(State::Error);
    }
    let mut lines = std::str::from_utf8(&bytes[..split])
        .map_err(|_| State::Error)?
        .split("\r\n");
    let mut status = lines.next().ok_or(State::Error)?.split(' ');
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/2" | "HTTP/3")) {
        return Err(State::Error);
    }
    match status.next() {
        Some("200") => (),
        Some("401") => return Err(State::Denied),
        Some("403")
            if lines.clone().any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("x-ratelimit-remaining") && value.trim() == "0"
                })
            }) =>
        {
            return Err(State::Quota);
        }
        Some("403" | "404") => return Err(State::Unknown),
        Some("410") => return Err(State::Unsupported),
        _ => return Err(State::Error),
    }
    let mut relations = std::collections::BTreeSet::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(State::Error)?;
        if name.trim() != name {
            return Err(State::Error);
        }
        if !name.eq_ignore_ascii_case("link") {
            continue;
        }
        // Only interpret GitHub's relation names. Never follow a returned URL.
        for entry in value.split(',') {
            let (url, rel) = entry.trim().split_once("; ").ok_or(State::Error)?;
            if !url.starts_with("<https://api.github.com/")
                || !url.ends_with('>')
                || !matches!(
                    rel,
                    "rel=\"first\"" | "rel=\"prev\"" | "rel=\"next\"" | "rel=\"last\""
                )
                || !relations.insert(rel)
            {
                return Err(State::Error);
            }
        }
    }
    let value = io::parse::<serde_json::Value>(body).map_err(|_| State::Error)?;
    let next = relations.contains("rel=\"next\"");
    if (!relations.is_empty() && !value.is_array())
        || (next && !value.as_array().is_some_and(|page| page.len() == 100))
        || (!next && relations.contains("rel=\"last\""))
    {
        return Err(State::Error);
    }
    Ok((value, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_hidden_fields_and_truncation_are_not_success() {
        for (code, state) in [
            (301, State::Error),
            (401, State::Denied),
            (403, State::Unknown),
            (404, State::Unknown),
            (410, State::Unsupported),
            (429, State::Error),
            (500, State::Error),
        ] {
            assert_eq!(
                response(format!("HTTP/2 {code}\r\n\r\nprivate").as_bytes()),
                Err(state)
            );
        }
        for raw in [
            "HTTP/2 200\r\nLink: <https://invalid>; rel=\"next\"\r\n\r\n[]",
            "HTTP/2 200\r\nLink: <https://invalid>; rel=next\r\n\r\n[]",
            "HTTP/2 200\r\nLink: malformed\r\n\r\n[]",
            "HTTP/1.1 200 OK\r\n\r\n{\"x\":1,\"x\":2}",
            "HTTP/2 200\r\n\r\n[",
            "HTTP/2 200\r\n\r\n{}{}",
        ] {
            assert_eq!(response(raw.as_bytes()), Err(State::Error));
        }
        assert_eq!(
            response(b"HTTP/2 200 \r\n\r\n[]").unwrap(),
            (serde_json::json!([]), false)
        );
    }

    #[test]
    fn continuation_is_consumed_only_as_a_local_page_number() {
        let body = serde_json::json!(vec![1; 100]);
        let raw = format!(
            "HTTP/2 200\r\nLink: <https://api.github.com/not-a-route>; rel=\"next\"\r\n\r\n{body}"
        );
        let mut routes = Vec::new();
        let result = super::super::list(
            &mut |route| {
                routes.push(route.to_owned());
                if routes.len() == 1 {
                    response(raw.as_bytes())
                } else {
                    response(
                        b"HTTP/2 200\r\nLink: <https://api.github.com/x>; rel=\"prev\"\r\n\r\n[2]",
                    )
                }
            },
            "/rules/branches/main?",
        )
        .unwrap();
        assert_eq!(
            routes,
            [
                "/rules/branches/main?per_page=100&page=1",
                "/rules/branches/main?per_page=100&page=2"
            ]
        );
        assert_eq!(result[100], 2);
    }

    #[test]
    fn exhausted_public_quota_is_not_mistaken_for_hidden_settings() {
        let (report, code) = super::super::inspect("org/project", None, None, |_| {
            response(b"HTTP/2 403\r\nx-ratelimit-remaining: 0\r\n\r\nprivate")
        })
        .unwrap();
        assert_eq!(report["controls"]["snapshot"], "unknown");
        assert_eq!(report["reason"], "public-rate-limit");
        assert_eq!(code, 2);
    }

    #[test]
    fn expired_deadline_rejects_before_process_start() {
        assert_eq!(
            get(
                "acme/project",
                "",
                Instant::now() - Duration::from_secs(1),
                &mut 100
            ),
            Err(State::Error)
        );
        assert_eq!(
            get("acme/project", "", Instant::now(), &mut 0),
            Err(State::Error)
        );
    }
}
