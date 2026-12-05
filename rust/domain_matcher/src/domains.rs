//! Frontières de domaines partagées : PSL embarquée, aucune requête réseau.
use std::net::IpAddr;

pub fn registrable_domain(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return host;
    }
    psl::domain_str(&host).unwrap_or(&host).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_boundaries() {
        assert_eq!(registrable_domain("login.amazon.co.uk."), "amazon.co.uk");
        assert_eq!(registrable_domain("amazon.com.evil.test"), "evil.test");
        assert_eq!(
            registrable_domain("login.attacker.github.io"),
            "attacker.github.io"
        );
        assert_eq!(registrable_domain("127.0.0.1"), "127.0.0.1");
        assert_eq!(registrable_domain("::1"), "::1");
    }
}
