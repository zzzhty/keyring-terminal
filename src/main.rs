//! Unlock the existing GNOME login collection on the user's session bus.
use gio::{
    glib::{self, Variant, translate::*, variant::ObjectPath},
    prelude::*,
};
use std::{
    ffi::{CStr, c_char, c_void},
    io::{self, IsTerminal},
    process::{Command, ExitCode, Stdio},
    ptr,
};
use zeroize::Zeroizing;

const LOGIN: &str = "/org/freedesktop/secrets/collection/login";
const SERVICE: &str = "org.freedesktop.secrets";
const INTERNAL: &str = "org.gnome.keyring.InternalUnsupportedGuiltRiddenInterface";
const OPEN_SESSION: u32 = 2;

// SecretService is a GDBusProxy subclass. libsecret owns session negotiation
// and encoding. Only this small set of libsecret calls needs native bindings.
type Proxy = gio::ffi::GDBusProxy;
#[link(name = "libsecret-1.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn secret_service_get_sync(
        flags: u32,
        cancel: *mut gio::ffi::GCancellable,
        error: *mut *mut glib::ffi::GError,
    ) -> *mut Proxy;
    fn secret_service_get_session_algorithms(service: *mut Proxy) -> *const c_char;
    fn secret_value_new(data: *const c_char, len: isize, mime: *const c_char) -> *mut c_void;
    fn secret_value_unref(value: *mut c_void);
    fn secret_service_encode_dbus_secret(
        service: *mut Proxy,
        value: *mut c_void,
    ) -> *mut glib::ffi::GVariant;
}

fn encrypted_password(service: &gio::DBusProxy) -> Result<Variant, &'static str> {
    let proxy = service.to_glib_none().0;
    // The algorithm string is borrowed from the live proxy.
    let alg = unsafe { secret_service_get_session_algorithms(proxy) };
    if alg.is_null() || unsafe { CStr::from_ptr(alg) } != c"dh-ietf1024-sha256-aes128-cbc-pkcs7" {
        return Err("未建立加密的密钥环会话。");
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("请在交互终端运行 unlock。");
    }
    let output = Command::new("/usr/bin/systemd-ask-password")
        .args(["-n", "--echo=no", "请输入 login 密钥环密码"])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|_| "无法启动 systemd-ask-password。")?;
    let password = Zeroizing::new(output.stdout);
    if !output.status.success() || password.is_empty() {
        return Err("已取消。");
    }
    // secret_value_new copies the given byte slice. Drop the private pipe
    // buffer immediately, then release the SecretValue once encoded.
    unsafe {
        let value = secret_value_new(
            password.as_ptr().cast(),
            password.len() as isize,
            c"text/plain".as_ptr(),
        );
        drop(password);
        if value.is_null() {
            return Err("无法创建密钥对象。");
        }
        let payload = secret_service_encode_dbus_secret(proxy, value);
        secret_value_unref(value);
        if payload.is_null() {
            return Err("密钥加密失败。");
        }
        Ok(from_glib_none(payload))
    }
}

fn run() -> Result<(), &'static str> {
    // Refuse core dumps before asking for any input.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err("不能禁用进程转储。");
    }
    let raw = unsafe { secret_service_get_sync(OPEN_SESSION, ptr::null_mut(), ptr::null_mut()) };
    if raw.is_null() {
        return Err("无法连接用户密钥环服务。");
    }
    // get_sync returns an owned reference.
    let service: gio::DBusProxy = unsafe { from_glib_full(raw) };
    let bus = service.connection();
    let owner = service.name_owner().ok_or("密钥环服务不可用。")?;
    let call = |dest: &str, path: &str, iface: &str, method: &str, params: Variant| {
        bus.call_sync(
            Some(dest),
            path,
            iface,
            method,
            Some(&params),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            6000,
            gio::Cancellable::NONE,
        )
    };
    let dbus = |method, name: &str| {
        call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            method,
            (name,).to_variant(),
        )
    };
    let (pid,) = dbus("GetConnectionUnixProcessID", &owner)
        .ok()
        .and_then(|v| v.get::<(u32,)>())
        .ok_or("无法确认密钥环服务进程。")?;
    let exe =
        std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|_| "无法确认密钥环程序路径。")?;
    if exe != std::path::Path::new("/usr/bin/gnome-keyring-daemon") {
        return Err("当前服务不是 GNOME Keyring。");
    }
    let locked = || {
        call(
            &owner,
            LOGIN,
            "org.freedesktop.DBus.Properties",
            "Get",
            ("org.freedesktop.Secret.Collection", "Locked").to_variant(),
        )
        .ok()
        .and_then(|v| v.get::<(Variant,)>())
        .and_then(|(v,)| v.get::<bool>())
        .ok_or("无法读取 login 密钥环状态。")
    };
    if locked()? {
        let payload = encrypted_password(&service)?;
        let login = ObjectPath::try_from(LOGIN).unwrap().to_variant();
        // Pin the call to the validated owner. This GNOME-specific method
        // unlocks in place, without starting a replacement daemon or GUI.
        call(
            &owner,
            "/org/freedesktop/secrets",
            INTERNAL,
            "UnlockWithMasterPassword",
            Variant::tuple_from_iter([login, payload]),
        )
        .map_err(|_| "解锁请求失败，请检查密钥环密码和 GNOME 服务。")?;
        if locked()?
            || dbus("GetNameOwner", SERVICE)
                .ok()
                .and_then(|v| v.get::<(String,)>())
                .is_none_or(|(current,)| current != owner.as_str())
        {
            return Err("未能确认原服务已解锁。");
        }
    }
    println!("login 密钥环已解锁。");
    Ok(())
}

// Standard Secret Service operations do not require opening an encrypted
// session. Resolve the existing owner and pin every call to that connection.
fn status_or_lock(lock: bool) -> Result<(), &'static str> {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .map_err(|_| "无法连接用户 D-Bus。")?;
    let call = |dest: &str, path: &str, iface: &str, method: &str, params: Variant| {
        bus.call_sync(
            Some(dest),
            path,
            iface,
            method,
            Some(&params),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            6000,
            gio::Cancellable::NONE,
        )
    };
    let owner = || {
        call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetNameOwner",
            (SERVICE,).to_variant(),
        )
        .ok()
        .and_then(|v| v.get::<(String,)>())
        .map(|(name,)| name)
        .ok_or("密钥环服务不可用。")
    };
    let existing = owner()?;
    let locked = || {
        call(
            &existing,
            LOGIN,
            "org.freedesktop.DBus.Properties",
            "Get",
            ("org.freedesktop.Secret.Collection", "Locked").to_variant(),
        )
        .ok()
        .and_then(|v| v.get::<(Variant,)>())
        .and_then(|(v,)| v.get::<bool>())
        .ok_or("无法读取 login 密钥环状态。")
    };
    let mut state = locked()?;
    if lock && !state {
        let login = ObjectPath::try_from(LOGIN).unwrap();
        let result = call(
            &existing,
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
            "Lock",
            (vec![login],).to_variant(),
        )
        .map_err(|_| "锁定请求失败。")?;
        let (_, prompt) = result
            .get::<(Vec<ObjectPath>, ObjectPath)>()
            .ok_or("无效的锁定响应。")?;
        if prompt.as_str() != "/" {
            return Err("锁定需要交互提示，未自动确认。");
        }
        state = locked()?;
        if !state {
            return Err("未能确认 login 密钥环已锁定。");
        }
    }
    if owner()? != existing {
        return Err("密钥环服务已变化，无法确认状态。");
    }
    println!(
        "{}",
        if state {
            "login 密钥环已锁定。"
        } else {
            "login 密钥环已解锁。"
        }
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => run(),
        [arg] if arg == "--status" => status_or_lock(false),
        [arg] if arg == "--lock" => status_or_lock(true),
        [arg] if arg == "-h" || arg == "--help" => {
            println!("解锁当前用户的 GNOME login 密钥环。");
            println!();
            println!("用法: unlock [选项]");
            println!();
            println!("  -h, --help  显示此帮助并退出");
            println!("  --status    只读查询 login 密钥环状态");
            println!("  --lock      锁定现有 login 密钥环");
            println!();
            println!("直接运行 unlock，按提示输入密码（不回显）；已解锁时仅确认状态。");
            return ExitCode::SUCCESS;
        }
        _ => Err("不支持的参数。使用 unlock --help 查看用法。"),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("unlock: {msg}");
            ExitCode::FAILURE
        }
    }
}
