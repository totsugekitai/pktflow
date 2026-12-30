//! Which REST API requests are refused for what their headers say: a web page
//! open in a browser must neither operate the daemon nor read its answers.
//! Some `GET`s that a page caused pass; see `route` in the `api` module for
//! what this relies on.

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use hyper::{
    HeaderMap,
    header::{HOST, HeaderValue, ORIGIN},
};

use crate::config::HostName;

const SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Why a request is refused.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// A `Host` header names something that the daemon is not addressed by.
    Host { value: String },
    /// The request has an `Origin` header.
    Origin,
    /// `Sec-Fetch-Site` says that another site caused the request.
    FetchSite { value: String },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host { value } => write!(
                f,
                "the Host header {value:?} is not accepted: it must name an IP address, \
                 localhost, or a name listed in `allowed_hosts` in the `[daemon]` section \
                 of the config file"
            ),
            Self::Origin => write!(
                f,
                "requests from web pages are not accepted (the request has an Origin header)"
            ),
            Self::FetchSite { value } => write!(
                f,
                "requests from web pages are not accepted (the Sec-Fetch-Site header is \
                 {value:?}, neither none nor same-origin)"
            ),
        }
    }
}

/// Decides from the headers of a request whether it may be handled.
pub(super) fn check(headers: &HeaderMap, allowed_hosts: &[HostName]) -> Result<(), Refusal> {
    check_host(headers, allowed_hosts)?;
    check_origin(headers)?;
    check_fetch_site(headers)
}

fn check_host(headers: &HeaderMap, allowed_hosts: &[HostName]) -> Result<(), Refusal> {
    // Browsers always send `Host`, so a request without one is not from a page.
    // A page can reach the daemon under a host name of its own that resolves to
    // it, so only names that are known to be the daemon's are accepted.
    let accepted = |value: &HeaderValue| {
        value
            .to_str()
            .ok()
            .and_then(host_of)
            .is_some_and(|host| is_daemon(&host, allowed_hosts))
    };
    match headers.get_all(HOST).iter().find(|value| !accepted(value)) {
        Some(value) => Err(Refusal::Host { value: text(value) }),
        None => Ok(()),
    }
}

/// The daemon serves no web pages, so no page has a reason to send it requests,
/// whatever origin it has.
fn check_origin(headers: &HeaderMap) -> Result<(), Refusal> {
    if headers.contains_key(ORIGIN) {
        Err(Refusal::Origin)
    } else {
        Ok(())
    }
}

/// Browsers leave `Origin` out of some requests, but say in `Sec-Fetch-Site`
/// what caused them: `none` is the user, `same-origin` the daemon itself.
fn check_fetch_site(headers: &HeaderMap) -> Result<(), Refusal> {
    let own = |value: &HeaderValue| value == "none" || value == "same-origin";
    match headers
        .get_all(SEC_FETCH_SITE)
        .iter()
        .find(|value| !own(value))
    {
        Some(value) => Err(Refusal::FetchSite { value: text(value) }),
        None => Ok(()),
    }
}

/// A header value as it is quoted in a message.
fn text(value: &HeaderValue) -> String {
    String::from_utf8_lossy(value.as_bytes()).into_owned()
}

/// What a `Host` value names.
enum Host {
    Ip,
    Name(HostName),
}

fn is_daemon(host: &Host, allowed_hosts: &[HostName]) -> bool {
    match host {
        Host::Ip => true,
        Host::Name(name) => *name == localhost() || allowed_hosts.contains(name),
    }
}

fn localhost() -> HostName {
    "localhost".parse().expect("a valid host name")
}

/// The host of `host[:port]`, or `None` if `value` is not of that form. The
/// port is only checked to be one: it says nothing about where a request is
/// from, and tunnels change it.
fn host_of(value: &str) -> Option<Host> {
    let (host, port) = match value.strip_prefix('[') {
        Some(rest) => {
            let (address, port) = rest.split_once(']')?;
            address.parse::<Ipv6Addr>().ok()?;
            (Host::Ip, port)
        }
        None => {
            // Splitting at the first colon leaves an unbracketed IPv6 address
            // with a port that is not one.
            let end = value.find(':').unwrap_or(value.len());
            let (name, port) = value.split_at(end);
            let host = match name.parse::<Ipv4Addr>() {
                Ok(_) => Host::Ip,
                Err(_) => Host::Name(name.parse().ok()?),
            };
            (host, port)
        }
    };
    is_port_suffix(port).then_some(host)
}

/// Whether `suffix` is empty or `:` followed by a port number.
fn is_port_suffix(suffix: &str) -> bool {
    suffix.is_empty()
        || suffix.strip_prefix(':').is_some_and(|port| {
            // `u16::from_str` alone would also accept a leading `+`.
            port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
        })
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderName;

    use super::*;

    fn headers(entries: &[(HeaderName, &[u8])]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in entries {
            headers.append(name, HeaderValue::from_bytes(value).unwrap());
        }
        headers
    }

    fn check_host_value(host: &str, allowed: &[HostName]) -> Result<(), Refusal> {
        check(&headers(&[(HOST, host.as_bytes())]), allowed)
    }

    #[test]
    fn a_host_that_is_an_ip_address_or_localhost_or_missing_is_accepted() {
        for host in [
            "127.0.0.1",
            "127.0.0.1:7878",
            "192.0.2.1:80",
            "[::1]",
            "[2001:db8::1]:7878",
            "localhost",
            "localhost:9000",
            "localhost:65535",
            "LOCALHOST.",
        ] {
            assert_eq!(check_host_value(host, &[]), Ok(()), "{host}");
        }
        assert_eq!(check(&HeaderMap::new(), &[]), Ok(()));
    }

    #[test]
    fn a_host_that_is_another_name_or_malformed_is_refused() {
        let hosts: [&[u8]; 23] = [
            b"example.com",
            b"example.com:7878",
            b"localhost.example.com",
            b"127.0.0.1.example.com",
            b"127.0.0.1.example.com:7878",
            b"evil-localhost",
            b"",
            b":7878",
            b"localhost@example.com",
            b"a@localhost",
            b"a@127.0.0.1",
            b"localhost:x",
            b"localhost:",
            b"localhost:+80",
            b"localhost:65536",
            b"127.0.0.1:80:80",
            b"::1",
            b"[::1",
            b"[::1]x",
            b"[127.0.0.1]",
            b"[localhost]",
            "l\u{f6}calhost".as_bytes(),
            b"localhost\xff",
        ];
        for host in hosts {
            let value = String::from_utf8_lossy(host).into_owned();
            let refusal =
                check(&headers(&[(HOST, host)]), &[]).expect_err(&format!("{value:?} accepted"));
            let message = refusal.to_string();
            assert!(message.contains(&format!("{value:?}")), "{message}");
            for allowed in ["IP address", "localhost", "`allowed_hosts`", "`[daemon]`"] {
                assert!(message.contains(allowed), "{message}");
            }
        }
    }

    #[test]
    fn a_listed_host_is_accepted_in_any_case_and_with_any_port_or_a_trailing_dot() {
        let allowed: Vec<HostName> = vec!["Dut1.Example.com".parse().unwrap()];
        for host in [
            "dut1.example.com",
            "DUT1.EXAMPLE.COM",
            "dut1.example.com.",
            "dut1.example.com:7878",
            "Dut1.Example.Com.:80",
        ] {
            assert_eq!(check_host_value(host, &allowed), Ok(()), "{host}");
        }
        for host in [
            "www.dut1.example.com",
            "example.com",
            "dut1",
            "dut1.example.com.example.net",
        ] {
            assert!(check_host_value(host, &allowed).is_err(), "{host}");
        }
    }

    #[test]
    fn one_host_header_that_is_not_accepted_is_enough_to_refuse() {
        for hosts in [["localhost", "example.com"], ["example.com", "localhost"]] {
            let headers = headers(&hosts.map(|host| (HOST, host.as_bytes())));
            assert_eq!(
                check(&headers, &[]),
                Err(Refusal::Host {
                    value: "example.com".to_string()
                }),
                "{hosts:?}"
            );
        }
    }

    #[test]
    fn a_request_with_an_origin_is_refused() {
        for origin in ["http://example.com", "null", "", "http://127.0.0.1:7878"] {
            let headers = headers(&[(HOST, b"127.0.0.1:7878"), (ORIGIN, origin.as_bytes())]);
            let refusal = check(&headers, &[]).expect_err(&format!("{origin:?} accepted"));
            assert_eq!(refusal, Refusal::Origin, "{origin:?}");
            let message = refusal.to_string();
            for part in ["requests from web pages are not accepted", "Origin header"] {
                assert!(message.contains(part), "{message}");
            }
        }
        // The Host header is checked first.
        let headers = headers(&[(HOST, b"example.com"), (ORIGIN, b"null")]);
        assert!(matches!(check(&headers, &[]), Err(Refusal::Host { .. })));
    }

    #[test]
    fn a_host_that_is_not_accepted_is_refused_even_for_a_same_origin_fetch() {
        let headers = headers(&[
            (HOST, b"example.com"),
            (HeaderName::from_static(SEC_FETCH_SITE), b"same-origin"),
        ]);
        assert_eq!(
            check(&headers, &[]),
            Err(Refusal::Host {
                value: "example.com".to_string()
            })
        );
    }

    #[test]
    fn an_origin_is_refused_whatever_sec_fetch_site_says() {
        for origin in ["http://example.com", "http://127.0.0.1:7878"] {
            for site in ["same-origin", "none"] {
                let headers = headers(&[
                    (HOST, b"127.0.0.1:7878"),
                    (ORIGIN, origin.as_bytes()),
                    (HeaderName::from_static(SEC_FETCH_SITE), site.as_bytes()),
                ]);
                assert_eq!(
                    check(&headers, &[]),
                    Err(Refusal::Origin),
                    "{origin} {site}"
                );
            }
        }
    }

    #[test]
    fn only_fetches_that_no_other_site_caused_are_accepted() {
        let check_sites = |sites: &[&str]| {
            let entries: Vec<(HeaderName, &[u8])> = sites
                .iter()
                .map(|site| (HeaderName::from_static(SEC_FETCH_SITE), site.as_bytes()))
                .collect();
            check(&headers(&entries), &[])
        };
        for sites in [&["none"][..], &["same-origin"], &["same-origin", "none"]] {
            assert_eq!(check_sites(sites), Ok(()), "{sites:?}");
        }
        for (sites, refused) in [
            (&["cross-site"][..], "cross-site"),
            (&["same-site"], "same-site"),
            (&["something-new"], "something-new"),
            (&[""], ""),
            (&["none", "cross-site"], "cross-site"),
            (&["cross-site", "none"], "cross-site"),
        ] {
            let refusal = check_sites(sites).expect_err(&format!("{sites:?} accepted"));
            assert_eq!(
                refusal,
                Refusal::FetchSite {
                    value: refused.to_string()
                },
                "{sites:?}"
            );
            let message = refusal.to_string();
            for part in [
                "requests from web pages are not accepted",
                "Sec-Fetch-Site",
                &format!("{refused:?}"),
            ] {
                assert!(message.contains(part), "{message}");
            }
        }
    }
}
