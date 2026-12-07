//! Which repository names a user may create: `<username>/<name>`, where the
//! username is the creator's namespace. Usernames follow GitHub's rule at the
//! identity provider and are unique regardless of case, so the namespace is
//! compared without regard to ASCII case.
use std::collections::HashMap;
use std::fmt;

use tonic::{Code, Status};
use tonic_types::{ErrorDetails, StatusExt};

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The caller's token names no username, so it has no namespace.
    NoUsername,
    /// The name is not `<username>/<name>` for the caller's username.
    OutsideNamespace { username: String },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NoUsername => {
                write!(
                    f,
                    "your account has no username to create repositories under"
                )
            }
            Refusal::OutsideNamespace { username } => write!(
                f,
                "create repositories under your namespace, as {username}/<name>"
            ),
        }
    }
}

impl Refusal {
    /// The answer to loreserver's `CreateResource`: an invalid
    /// `resource_name` in Lore's error model, which loreserver passes on to the
    /// client as "Invalid repository name: <message>".
    pub fn into_status(self) -> Status {
        let details = ErrorDetails::with_error_info(
            "ERROR_REASON_INVALID_FORMAT",
            "lore.error.v1",
            HashMap::from([("field".to_string(), "resource_name".to_string())]),
        );
        Status::with_error_details(Code::InvalidArgument, self.to_string(), details)
    }
}

/// Whether the holder of `username` may create a repository named `name`.
pub fn check(name: &str, username: Option<&str>) -> Result<(), Refusal> {
    let username = match username {
        Some(u) if !u.is_empty() => u,
        _ => return Err(Refusal::NoUsername),
    };
    match name.split_once('/') {
        Some((namespace, repository))
            if namespace.eq_ignore_ascii_case(username)
                && !repository.is_empty()
                && !repository.contains('/') =>
        {
            Ok(())
        }
        _ => Err(Refusal::OutsideNamespace {
            username: username.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use tonic::Code;
    use tonic_types::StatusExt;

    use super::{check, Refusal};

    fn outside(username: &str) -> Result<(), Refusal> {
        Err(Refusal::OutsideNamespace {
            username: username.to_string(),
        })
    }

    #[test]
    fn own_namespace_is_allowed() {
        assert_eq!(check("alice/game", Some("alice")), Ok(()));
    }

    #[test]
    fn namespace_ignores_case() {
        assert_eq!(check("Alice/game", Some("alice")), Ok(()));
        assert_eq!(check("alice/game", Some("ALICE")), Ok(()));
    }

    #[test]
    fn another_users_namespace_is_refused() {
        assert_eq!(check("bob/game", Some("alice")), outside("alice"));
    }

    #[test]
    fn a_prefix_of_the_username_is_not_the_namespace() {
        assert_eq!(check("ali/game", Some("alice")), outside("alice"));
        assert_eq!(check("alice2/game", Some("alice")), outside("alice"));
    }

    #[test]
    fn top_level_names_are_refused() {
        assert_eq!(check("game", Some("alice")), outside("alice"));
        assert_eq!(check("alice", Some("alice")), outside("alice"));
    }

    #[test]
    fn deeper_names_are_refused() {
        assert_eq!(check("alice/a/b", Some("alice")), outside("alice"));
    }

    #[test]
    fn an_empty_repository_segment_is_refused() {
        assert_eq!(check("alice/", Some("alice")), outside("alice"));
    }

    #[test]
    fn a_token_without_username_is_refused() {
        assert_eq!(check("alice/game", None), Err(Refusal::NoUsername));
        assert_eq!(check("/game", Some("")), Err(Refusal::NoUsername));
    }

    #[test]
    fn refusal_names_the_namespace() {
        let message = outside("alice").unwrap_err().to_string();
        assert!(message.contains("alice/<name>"), "{message}");
    }

    // loreserver (repository_registry.rs, is_invalid_name) shows the message
    // as "Invalid repository name: ..." only for this shape; any other refusal
    // reaches the user as a bare "permission denied".
    #[test]
    fn refusal_reaches_loreserver_as_an_invalid_resource_name() {
        let status = outside("alice").unwrap_err().into_status();
        assert_eq!(status.code(), Code::InvalidArgument);
        assert!(
            status.message().contains("alice/<name>"),
            "{}",
            status.message()
        );
        let info = status
            .get_error_details()
            .error_info()
            .cloned()
            .expect("an ErrorInfo detail");
        assert_eq!(info.domain, "lore.error.v1");
        assert_eq!(info.reason, "ERROR_REASON_INVALID_FORMAT");
        assert_eq!(
            info.metadata.get("field").map(String::as_str),
            Some("resource_name")
        );
    }
}
