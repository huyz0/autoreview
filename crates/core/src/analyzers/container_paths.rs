pub(super) fn is_docker_unix_socket(path: &str) -> bool {
    if !path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    let mut components = path.split('/').filter(|part| !matches!(*part, "" | "."));
    match (components.next(), components.next()) {
        (Some("run"), Some("docker.sock")) => components.next().is_none(),
        (Some("var"), Some("run")) => {
            components.next() == Some("docker.sock") && components.next().is_none()
        }
        (Some("run"), Some("user")) => {
            components
                .next()
                .is_some_and(|user| user.bytes().all(|byte| byte.is_ascii_digit()))
                && components.next() == Some("docker.sock")
                && components.next().is_none()
        }
        _ => false,
    }
}

pub(super) fn is_docker_unix_socket_parent(path: &str) -> bool {
    is_docker_unix_socket(&format!("{}/docker.sock", path.trim_end_matches('/')))
}
