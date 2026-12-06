use crate::BridgeError;

pub const MAX_STEAM_ID_LEN: usize = 10;
pub const MAX_GOG_ID_LEN: usize = 15;
pub const MAX_EPIC_ID_LEN: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledGameKey {
    pub store: String,
    pub external_id: String,
    pub launch_id: String,
    pub name: String,
}

pub fn is_valid_steam_launch_id(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_STEAM_ID_LEN {
        return false;
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(raw.parse::<u64>(), Ok(id) if id > 0)
}

pub fn is_valid_gog_launch_id(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_GOG_ID_LEN {
        return false;
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(raw.parse::<u64>(), Ok(id) if id > 0)
}

pub fn is_valid_epic_launch_id(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_EPIC_ID_LEN {
        return false;
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        return false;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    raw.bytes().any(|b| b.is_ascii_alphanumeric())
}

/// Strictly constructs an allowlisted store launcher URI.
/// Never runs shell commands, arbitrary paths, or executables.
pub fn build_launcher_uri(store: &str, launch_id: &str) -> Result<String, BridgeError> {
    match store {
        "steam" => {
            if !is_valid_steam_launch_id(launch_id) {
                return Err(BridgeError::InvalidLaunchRequest("invalid_steam_launch_id"));
            }
            Ok(format!("steam://rungameid/{launch_id}"))
        }
        "gog" => {
            if !is_valid_gog_launch_id(launch_id) {
                return Err(BridgeError::InvalidLaunchRequest("invalid_gog_launch_id"));
            }
            Ok(format!("goggalaxy://openGameView/{launch_id}"))
        }
        "epic" => {
            if !is_valid_epic_launch_id(launch_id) {
                return Err(BridgeError::InvalidLaunchRequest("invalid_epic_launch_id"));
            }
            Ok(format!(
                "com.epicgames.launcher://apps/{launch_id}?action=launch&silent=true"
            ))
        }
        _ => Err(BridgeError::InvalidLaunchRequest("unsupported_store")),
    }
}

/// Validates store + launch_id syntax AND verifies the game is present in the
/// locally discovered installed game set before returning the allowlisted URI.
pub fn resolve_verified_launch_uri(
    store: &str,
    launch_id: &str,
    installed: &[InstalledGameKey],
) -> Result<String, BridgeError> {
    let uri = build_launcher_uri(store, launch_id)?;
    let is_installed = installed
        .iter()
        .any(|entry| entry.store == store && entry.launch_id == launch_id);
    if !is_installed {
        return Err(BridgeError::GameNotInstalled);
    }
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_allowlisted_launcher_uris_for_steam_gog_and_epic() {
        assert_eq!(
            build_launcher_uri("steam", "632470").unwrap(),
            "steam://rungameid/632470"
        );
        assert_eq!(
            build_launcher_uri("gog", "1207658924").unwrap(),
            "goggalaxy://openGameView/1207658924"
        );
        assert_eq!(
            build_launcher_uri("epic", "77f2b98e2cef40c8a7437518bfac20e7").unwrap(),
            "com.epicgames.launcher://apps/77f2b98e2cef40c8a7437518bfac20e7?action=launch&silent=true"
        );
        assert_eq!(
            build_launcher_uri("epic", "Sugar_v1.2-Live").unwrap(),
            "com.epicgames.launcher://apps/Sugar_v1.2-Live?action=launch&silent=true"
        );
    }

    #[test]
    fn rejects_injection_traversal_and_invalid_store_or_id_values() {
        // Unsupported or unnormalized store names
        for bad_store in [
            "",
            "STEAM",
            " steam",
            "steam ",
            "xbox",
            "file",
            "cmd",
            "powershell",
            "steam;calc",
        ] {
            assert!(
                matches!(
                    build_launcher_uri(bad_store, "632470"),
                    Err(BridgeError::InvalidLaunchRequest("unsupported_store"))
                ),
                "expected store {bad_store:?} to be rejected"
            );
        }

        // Steam ID rejections
        for bad_steam in [
            "",
            "0",
            "0000",
            "632470 ",
            " 632470",
            "632470/../../evil",
            "632470?arg=1",
            "632470&calc",
            "632470;rm -rf /",
            "abc",
            "12345678901", // > 10 digits
            "-632470",
        ] {
            assert!(
                matches!(
                    build_launcher_uri("steam", bad_steam),
                    Err(BridgeError::InvalidLaunchRequest("invalid_steam_launch_id"))
                ),
                "expected steam id {bad_steam:?} to be rejected"
            );
        }

        // GOG ID rejections
        for bad_gog in [
            "",
            "0",
            "1207658924\n",
            "1207658924/open",
            "witcher_3",
            "1234567890123456", // > 15 digits
            "1207658924&exec=1",
        ] {
            assert!(
                matches!(
                    build_launcher_uri("gog", bad_gog),
                    Err(BridgeError::InvalidLaunchRequest("invalid_gog_launch_id"))
                ),
                "expected gog id {bad_gog:?} to be rejected"
            );
        }

        // Epic ID rejections (traversal, query/fragment injection, shell metachars, length > 80)
        let overlong_epic = "a".repeat(81);
        for bad_epic in [
            "",
            ".",
            "..",
            "...",
            "---",
            "foo..bar",
            "app/sub",
            "app\\sub",
            "app?action=uninstall",
            "app&evil=1",
            "app#frag",
            "app name",
            "app;whoami",
            "app|cat",
            "app$(id)",
            "app`id`",
            "app%2f..",
            "app\0null",
            "app\nline",
            overlong_epic.as_str(),
        ] {
            assert!(
                matches!(
                    build_launcher_uri("epic", bad_epic),
                    Err(BridgeError::InvalidLaunchRequest("invalid_epic_launch_id"))
                ),
                "expected epic id {bad_epic:?} to be rejected"
            );
        }
    }

    #[test]
    fn verifies_game_is_locally_installed_before_returning_uri() {
        let installed = vec![
            InstalledGameKey {
                store: "steam".to_string(),
                external_id: "632470".to_string(),
                launch_id: "632470".to_string(),
                name: "Disco Elysium".to_string(),
            },
            InstalledGameKey {
                store: "gog".to_string(),
                external_id: "1207658924".to_string(),
                launch_id: "1207658924".to_string(),
                name: "The Witcher 3".to_string(),
            },
            InstalledGameKey {
                store: "epic".to_string(),
                external_id: "Sugar".to_string(),
                launch_id: "Sugar".to_string(),
                name: "Rocket League".to_string(),
            },
        ];

        assert_eq!(
            resolve_verified_launch_uri("steam", "632470", &installed).unwrap(),
            "steam://rungameid/632470"
        );
        assert_eq!(
            resolve_verified_launch_uri("gog", "1207658924", &installed).unwrap(),
            "goggalaxy://openGameView/1207658924"
        );
        assert_eq!(
            resolve_verified_launch_uri("epic", "Sugar", &installed).unwrap(),
            "com.epicgames.launcher://apps/Sugar?action=launch&silent=true"
        );

        // Uninstalled valid IDs are strictly rejected
        assert_eq!(
            resolve_verified_launch_uri("steam", "1091500", &installed),
            Err(BridgeError::GameNotInstalled)
        );
        assert_eq!(
            resolve_verified_launch_uri("gog", "632470", &installed),
            Err(BridgeError::GameNotInstalled)
        );
        assert_eq!(
            resolve_verified_launch_uri("epic", "OtherGame", &installed),
            Err(BridgeError::GameNotInstalled)
        );
        // Invalid syntax fails before installation check
        assert!(matches!(
            resolve_verified_launch_uri("steam", "632470;evil", &installed),
            Err(BridgeError::InvalidLaunchRequest(_))
        ));
    }
}
