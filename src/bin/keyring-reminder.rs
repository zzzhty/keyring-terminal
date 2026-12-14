//! Observe unlock requests on a private monitor connection. All queries go
//! through a second connection. Never request credentials or inspect call bodies.
use gio::{
    BusType, Cancellable, DBusCallFlags, DBusConnection, DBusConnectionFlags, DBusMessageType,
    glib::{self, ToVariant, Variant},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Read, Seek, Write},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    process,
    sync::mpsc,
    time::Duration,
};

const BUS: &str = "org.freedesktop.DBus";
const SERVICE: &str = "org.freedesktop.secrets";
const LOGIN: &str = "/org/freedesktop/secrets/collection/login";
const RULES: [&str; 2] = [
    "type='method_call',path='/org/freedesktop/secrets',interface='org.freedesktop.Secret.Service',member='Unlock'",
    "type='method_call',path_namespace='/org/freedesktop/secrets/prompt',interface='org.freedesktop.Secret.Prompt',member='Prompt'",
];
const INTERVAL: i64 = 60_000_000; // GLib monotonic microseconds

struct Terminal {
    file: File,
    number: u32,
    session: u32,
    label: &'static str,
}

impl Terminal {
    fn for_pid(pid: u32) -> Option<Self> {
        let proc = format!("/proc/{pid}");
        let uid = unsafe { libc::geteuid() };
        if fs::metadata(&proc).ok()?.uid() != uid {
            return None;
        }
        // tty_nr is the controlling terminal even for a helper whose standard
        // streams were redirected by its parent. Never walk unrelated shells.
        let stat = fs::read_to_string(format!("{proc}/stat")).ok()?;
        let (name, session, dev) = terminal_fields(&stat)?;
        if libc::major(dev) != 136 {
            return None;
        }
        let number = libc::minor(dev);
        let path = format!("/dev/pts/{number}");
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(&path)
            .ok()?;
        let meta = file.metadata().ok()?;
        let theirs = fs::metadata(format!("{proc}/root{path}")).ok()?;
        if !meta.file_type().is_char_device()
            || meta.uid() != uid
            || meta.rdev() != dev
            || (meta.dev(), meta.ino()) != (theirs.dev(), theirs.ino())
            || !file.is_terminal()
        {
            return None;
        }
        // No untrusted process names or arguments are ever rendered.
        let label = match name {
            "gh" => "GitHub CLI",
            "copilot" => "Copilot",
            _ => "当前程序",
        };
        Some(Self {
            file,
            number,
            session,
            label,
        })
    }

    fn stamp(&self) -> io::Result<File> {
        let root = glib::user_runtime_dir().join("keyring-reminder");
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&root)?;
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join(format!("pts-{}", self.number)))
    }

    fn remind(&mut self, startup: bool) -> io::Result<()> {
        // Share a bounded per-PTY cooldown with the shell startup check.
        // A recycled PTY in a different session gets its own first reminder.
        let mut stamp = self.stamp()?;
        match stamp.try_lock() {
            Ok(()) => (),
            Err(std::fs::TryLockError::WouldBlock) => return Ok(()),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
        let mut data = String::new();
        (&mut stamp).take(64).read_to_string(&mut data)?;
        let now = glib::monotonic_time();
        if recent(&data, self.session, now) {
            return Ok(());
        }
        let line = if startup {
            "密钥环已锁定，运行 unlock 解锁。\n".to_owned()
        } else {
            format!(
                "\n{} 需要访问已锁定的密钥环。请运行 unlock 解锁后重试。\n",
                self.label
            )
        };
        self.file.write_all(line.as_bytes())?;
        stamp.rewind()?;
        stamp.set_len(0)?;
        write!(stamp, "{} {now}", self.session)
    }
}

fn recent(data: &str, session: u32, now: i64) -> bool {
    data.split_once(' ').is_some_and(|(id, ts)| {
        id.parse() == Ok(session)
            && ts
                .parse::<i64>()
                .is_ok_and(|t| (0..INTERVAL).contains(&now.saturating_sub(t)))
    })
}

fn query(
    bus: &DBusConnection,
    dest: &str,
    path: &str,
    iface: &str,
    method: &str,
    params: Variant,
) -> Option<Variant> {
    bus.call_sync(
        Some(dest),
        path,
        iface,
        method,
        Some(&params),
        None,
        DBusCallFlags::NO_AUTO_START,
        800,
        Cancellable::NONE,
    )
    .ok()
}

fn handle(bus: &DBusConnection, sender: &str, destination: &str) -> Option<()> {
    let lookup = |method, name: &str| {
        query(
            bus,
            BUS,
            "/org/freedesktop/DBus",
            BUS,
            method,
            (name,).to_variant(),
        )
    };
    let (pid,) = lookup("GetConnectionUnixProcessID", sender)?.get::<(u32,)>()?;
    let mut terminal = Terminal::for_pid(pid)?;
    let (owner,) = lookup("GetNameOwner", SERVICE)?.get::<(String,)>()?;
    if destination != SERVICE && destination != owner {
        return None;
    }
    let (locked,) = query(
        bus,
        &owner,
        LOGIN,
        "org.freedesktop.DBus.Properties",
        "Get",
        ("org.freedesktop.Secret.Collection", "Locked").to_variant(),
    )?
    .get::<(Variant,)>()?;
    if locked.get::<bool>()? {
        terminal.remind(false).ok()?;
    }
    Some(())
}

fn listen() -> Result<(), Box<dyn std::error::Error>> {
    let bus = gio::bus_get_sync(BusType::Session, Cancellable::NONE)?;
    bus.set_exit_on_close(false);
    let address = gio::dbus_address_get_for_bus_sync(BusType::Session, Cancellable::NONE)?;
    let monitor = DBusConnection::for_address_sync(
        &address,
        DBusConnectionFlags::AUTHENTICATION_CLIENT | DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        Cancellable::NONE,
    )?;
    let (tx, rx) = mpsc::sync_channel(128);
    // GIO runs filters on its I/O worker. Queue headers only, and swallow
    // monitored method calls so GIO never replies on the monitor connection.
    let _filter = monitor.add_filter(move |_, msg, incoming| {
        if incoming && msg.message_type() == DBusMessageType::MethodCall {
            if let (Some(from), Some(to)) = (msg.sender(), msg.destination())
                && from.starts_with(':')
                && (to == SERVICE || to.starts_with(':'))
                && (msg.member().as_deref() == Some("Unlock")
                    || msg
                        .path()
                        .is_some_and(|p| p.starts_with("/org/freedesktop/secrets/prompt/u")))
            {
                let _ = tx.try_send((from.to_string(), to.to_string()));
            }
            return None;
        }
        Some(msg.clone())
    });
    monitor.call_sync(
        Some(BUS),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus.Monitoring",
        "BecomeMonitor",
        Some(&(RULES.to_vec(), 0u32).to_variant()),
        None,
        DBusCallFlags::NONE,
        3000,
        Cancellable::NONE,
    )?;
    println!("Ready for Secret Service unlock requests");
    while !monitor.is_closed() && !bus.is_closed() {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok((sender, dest)) => {
                handle(&bus, &sender, &dest);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Err("session bus disconnected".into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("--startup") => {
            if io::stdin().is_terminal() && io::stderr().is_terminal() {
                let mut tty = Terminal::for_pid(process::id()).ok_or("no matching PTY")?;
                tty.remind(true)?;
            }
            Ok(())
        }
        Some("--listen") => listen(),
        _ => Err("usage: keyring-reminder --listen | --startup".into()),
    }
}

fn terminal_fields(stat: &str) -> Option<(&str, u32, libc::dev_t)> {
    // /proc/PID/stat fields after comm: state, ppid, pgrp, session, tty_nr.
    // comm itself can include spaces and closing parentheses.
    let (prefix, fields) = stat.rsplit_once(") ")?;
    let name = prefix.split_once('(')?.1;
    let mut parts = fields.split_whitespace().skip(3);
    Some((
        name,
        parts.next()?.parse().ok()?,
        parts.next()?.parse::<u32>().ok()?.into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolves_tty_after_session_and_process_group() {
        assert_eq!(
            terminal_fields("100 (gh) R 21 25 33 34817 25 0"),
            Some(("gh", 33, 34817))
        );
        assert_eq!(
            terminal_fields("101 (no) tty) S 1 2 88 0 -1"),
            Some(("no) tty", 88, 0))
        );
    }
    #[test]
    fn cooldown_expires_and_does_not_follow_a_reused_pty() {
        assert!(recent("9 100", 9, INTERVAL + 99));
        assert!(!recent("9 100", 9, INTERVAL + 100));
        assert!(!recent("9 100", 10, 101));
    }
}
