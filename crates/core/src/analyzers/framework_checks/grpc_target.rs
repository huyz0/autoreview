use std::net::IpAddr;

pub(super) fn remote_tcp_endpoint(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    if !port.bytes().all(|digit| digit.is_ascii_digit())
        || !port.parse::<u16>().is_ok_and(|port| port > 0)
    {
        return false;
    }
    if let Some(ipv6) = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        return ipv6.parse::<std::net::Ipv6Addr>().is_ok_and(|addr| {
            remote_ip(addr.to_ipv4_mapped().map_or(IpAddr::V6(addr), IpAddr::V4))
        });
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return remote_ip(ip);
    }
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= 253
        && name != "localhost"
        && !name.ends_with(".localhost")
        && !name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn remote_ip(addr: IpAddr) -> bool {
    !addr.is_loopback()
        && !addr.is_unspecified()
        && !addr.is_multicast()
        && !matches!(addr, IpAddr::V4(address) if address.is_broadcast())
}
