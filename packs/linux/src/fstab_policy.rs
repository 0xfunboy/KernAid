//! Shared boot semantics for diagnosis and the two read-only previews.
//! A deferred mount can still depend on a crypttab mapping at first access.

pub(crate) fn automount(options: &[&str]) -> bool {
    options
        .iter()
        .any(|option| matches!(*option, "x-systemd.automount" | "comment=systemd.automount"))
}

pub(crate) fn explicit_dependency(options: &[&str]) -> bool {
    options
        .iter()
        .any(|option| *option == "x-initrd.mount" || option.starts_with("x-systemd.required-by="))
        || (options.contains(&"auto") && options.contains(&"noauto"))
        || (options.contains(&"fail") && options.contains(&"nofail"))
}

pub(crate) fn optional_at_boot(options: &[&str]) -> bool {
    !explicit_dependency(options)
        && (options.contains(&"nofail") || options.contains(&"noauto") || automount(options))
}
