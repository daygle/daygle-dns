//! A small binding to the system GSS-API library (MIT Kerberos or Heimdal),
//! for GSS-TSIG (RFC 3645).
//!
//! The library is loaded when first needed rather than linked, so the
//! server builds and runs without Kerberos installed: GSS-TSIG is then
//! simply unavailable, and [`load`] says why. Only what GSS-TSIG uses is
//! bound: accepting (and, for clients and tests, initiating) a security
//! context, and making and checking per-message MICs with it.
//!
//! macOS is not supported: its GSS framework packs these structures
//! differently.

use std::ffi::{c_char, c_int, c_void, CString};
use std::sync::OnceLock;

type OmUint32 = u32;
type Name = *mut c_void;
type Ctx = *mut c_void;
type Cred = *mut c_void;

#[repr(C)]
struct Buffer {
    length: usize,
    value: *mut c_void,
}

impl Buffer {
    fn empty() -> Self {
        Self {
            length: 0,
            value: std::ptr::null_mut(),
        }
    }

    /// A buffer the library only reads.
    fn borrowed(bytes: &[u8]) -> Self {
        Self {
            length: bytes.len(),
            value: bytes.as_ptr() as *mut c_void,
        }
    }
}

#[repr(C)]
struct Oid {
    length: OmUint32,
    elements: *mut c_void,
}

#[repr(C)]
struct KeyValue {
    key: *const c_char,
    value: *const c_char,
}

#[repr(C)]
struct KeyValueSet {
    count: OmUint32,
    elements: *const KeyValue,
}

const CONTINUE_NEEDED: OmUint32 = 1;
const DUPLICATE_TOKEN: OmUint32 = 2;
const OLD_TOKEN: OmUint32 = 4;
const ERROR_MASK: OmUint32 = 0xffff_0000;
const GSS_CODE: c_int = 1;
const MECH_CODE: c_int = 2;
const INDEFINITE: OmUint32 = 0xffff_ffff;
const ACCEPT: c_int = 2;
const MUTUAL_FLAG: OmUint32 = 2;
const REPLAY_FLAG: OmUint32 = 4;
const SEQUENCE_FLAG: OmUint32 = 8;
const INTEG_FLAG: OmUint32 = 32;

/// 1.2.840.113554.1.2.2.1: a Kerberos principal name.
const KRB5_PRINCIPAL_NAME: &[u8] = b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x01";
/// 1.2.840.113554.1.2.2: the Kerberos 5 mechanism.
const KRB5_MECH: &[u8] = b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";

fn oid(bytes: &'static [u8]) -> Oid {
    Oid {
        length: bytes.len() as OmUint32,
        elements: bytes.as_ptr() as *mut c_void,
    }
}

type AcquireCredFrom = unsafe extern "C" fn(
    *mut OmUint32,
    Name,
    OmUint32,
    *mut c_void,
    c_int,
    *const KeyValueSet,
    *mut Cred,
    *mut c_void,
    *mut OmUint32,
) -> OmUint32;
type AcceptSecContext = unsafe extern "C" fn(
    *mut OmUint32,
    *mut Ctx,
    Cred,
    *mut Buffer,
    *mut c_void,
    *mut Name,
    *mut *mut Oid,
    *mut Buffer,
    *mut OmUint32,
    *mut OmUint32,
    *mut Cred,
) -> OmUint32;
type InitSecContext = unsafe extern "C" fn(
    *mut OmUint32,
    Cred,
    *mut Ctx,
    Name,
    *const Oid,
    OmUint32,
    OmUint32,
    *mut c_void,
    *mut Buffer,
    *mut *mut Oid,
    *mut Buffer,
    *mut OmUint32,
    *mut OmUint32,
) -> OmUint32;
type ImportName =
    unsafe extern "C" fn(*mut OmUint32, *mut Buffer, *const Oid, *mut Name) -> OmUint32;
type DisplayName =
    unsafe extern "C" fn(*mut OmUint32, Name, *mut Buffer, *mut *mut Oid) -> OmUint32;
type GetMic =
    unsafe extern "C" fn(*mut OmUint32, Ctx, OmUint32, *mut Buffer, *mut Buffer) -> OmUint32;
type VerifyMic =
    unsafe extern "C" fn(*mut OmUint32, Ctx, *mut Buffer, *mut Buffer, *mut OmUint32) -> OmUint32;
type ReleaseBuffer = unsafe extern "C" fn(*mut OmUint32, *mut Buffer) -> OmUint32;
type ReleaseName = unsafe extern "C" fn(*mut OmUint32, *mut Name) -> OmUint32;
type ReleaseCred = unsafe extern "C" fn(*mut OmUint32, *mut Cred) -> OmUint32;
type DeleteSecContext = unsafe extern "C" fn(*mut OmUint32, *mut Ctx, *mut Buffer) -> OmUint32;
type DisplayStatus = unsafe extern "C" fn(
    *mut OmUint32,
    OmUint32,
    c_int,
    *const Oid,
    *mut OmUint32,
    *mut Buffer,
) -> OmUint32;

/// The loaded library's entry points.
struct Library {
    acquire_cred_from: AcquireCredFrom,
    accept_sec_context: AcceptSecContext,
    init_sec_context: InitSecContext,
    import_name: ImportName,
    display_name: DisplayName,
    get_mic: GetMic,
    verify_mic: VerifyMic,
    release_buffer: ReleaseBuffer,
    release_name: ReleaseName,
    release_cred: ReleaseCred,
    delete_sec_context: DeleteSecContext,
    display_status: DisplayStatus,
}

/// Library names tried in order: MIT Kerberos, then Heimdal.
#[cfg(all(unix, not(target_os = "macos")))]
const LIBRARIES: &[&str] = &[
    "libgssapi_krb5.so.2",
    "libgssapi_krb5.so",
    "libgssapi.so.3",
    "libgssapi.so",
];

#[cfg(all(unix, not(target_os = "macos")))]
fn open() -> Result<Library, String> {
    let mut handle = std::ptr::null_mut();
    for name in LIBRARIES {
        let name = CString::new(*name).expect("no NUL in library names");
        // SAFETY: dlopen takes a NUL-terminated path; the handle is kept
        // for the life of the process.
        handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if !handle.is_null() {
            break;
        }
    }
    if handle.is_null() {
        return Err(format!(
            "no GSS-API library found (install MIT Kerberos, e.g. libgssapi-krb5-2; tried {})",
            LIBRARIES.join(", ")
        ));
    }
    let symbol = |name: &str| -> Result<*mut c_void, String> {
        let c = CString::new(name).expect("no NUL in symbol names");
        // SAFETY: a valid handle and a NUL-terminated symbol name.
        let found = unsafe { libc::dlsym(handle, c.as_ptr()) };
        if found.is_null() {
            Err(format!("the GSS-API library has no {name}"))
        } else {
            Ok(found)
        }
    };
    // SAFETY: each symbol is the GSS-API function of that name, whose C
    // signature (RFC 2744, and MIT's gss_acquire_cred_from) the type
    // describes.
    unsafe {
        Ok(Library {
            acquire_cred_from: std::mem::transmute::<*mut c_void, AcquireCredFrom>(symbol(
                "gss_acquire_cred_from",
            )?),
            accept_sec_context: std::mem::transmute::<*mut c_void, AcceptSecContext>(symbol(
                "gss_accept_sec_context",
            )?),
            init_sec_context: std::mem::transmute::<*mut c_void, InitSecContext>(symbol(
                "gss_init_sec_context",
            )?),
            import_name: std::mem::transmute::<*mut c_void, ImportName>(symbol("gss_import_name")?),
            display_name: std::mem::transmute::<*mut c_void, DisplayName>(symbol(
                "gss_display_name",
            )?),
            get_mic: std::mem::transmute::<*mut c_void, GetMic>(symbol("gss_get_mic")?),
            verify_mic: std::mem::transmute::<*mut c_void, VerifyMic>(symbol("gss_verify_mic")?),
            release_buffer: std::mem::transmute::<*mut c_void, ReleaseBuffer>(symbol(
                "gss_release_buffer",
            )?),
            release_name: std::mem::transmute::<*mut c_void, ReleaseName>(symbol(
                "gss_release_name",
            )?),
            release_cred: std::mem::transmute::<*mut c_void, ReleaseCred>(symbol(
                "gss_release_cred",
            )?),
            delete_sec_context: std::mem::transmute::<*mut c_void, DeleteSecContext>(symbol(
                "gss_delete_sec_context",
            )?),
            display_status: std::mem::transmute::<*mut c_void, DisplayStatus>(symbol(
                "gss_display_status",
            )?),
        })
    }
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
fn open() -> Result<Library, String> {
    Err("GSS-TSIG is only supported on Linux and the BSDs".to_string())
}

static LIBRARY: OnceLock<Result<Library, String>> = OnceLock::new();

/// The GSS-API library, loaded on first use; why not, when it cannot be.
fn library() -> Result<&'static Library, String> {
    LIBRARY.get_or_init(open).as_ref().map_err(Clone::clone)
}

/// Whether a GSS-API library can be loaded; why not, when it cannot.
pub fn load() -> Result<(), String> {
    library().map(|_| ())
}

/// The library's text for a failed call.
fn describe(lib: &Library, call: &str, major: OmUint32, minor: OmUint32) -> String {
    let mut parts = Vec::new();
    for (code, kind) in [(major, GSS_CODE), (minor, MECH_CODE)] {
        if kind == MECH_CODE && code == 0 {
            continue;
        }
        let mut context: OmUint32 = 0;
        loop {
            let mut ignored: OmUint32 = 0;
            let mut text = Buffer::empty();
            // SAFETY: valid out-pointers; the buffer is released below.
            let status = unsafe {
                (lib.display_status)(
                    &mut ignored,
                    code,
                    kind,
                    std::ptr::null(),
                    &mut context,
                    &mut text,
                )
            };
            if status & ERROR_MASK != 0 {
                break;
            }
            parts.push(take(lib, &mut text));
            if context == 0 {
                break;
            }
        }
    }
    if parts.is_empty() {
        format!("{call} failed (major {major:#x}, minor {minor})")
    } else {
        format!("{call}: {}", parts.join("; "))
    }
}

/// Copy a buffer the library allocated, and release it.
fn take(lib: &Library, buffer: &mut Buffer) -> String {
    String::from_utf8_lossy(&take_bytes(lib, buffer)).into_owned()
}

fn take_bytes(lib: &Library, buffer: &mut Buffer) -> Vec<u8> {
    let bytes = if buffer.value.is_null() || buffer.length == 0 {
        Vec::new()
    } else {
        // SAFETY: the library allocated `length` bytes at `value`.
        unsafe { std::slice::from_raw_parts(buffer.value as *const u8, buffer.length) }.to_vec()
    };
    let mut minor = 0;
    // SAFETY: a buffer the library allocated (or an empty one).
    unsafe { (lib.release_buffer)(&mut minor, buffer) };
    bytes
}

fn import_principal(lib: &Library, principal: &str) -> Result<Name, String> {
    let mut minor = 0;
    let mut name: Name = std::ptr::null_mut();
    let mut text = Buffer::borrowed(principal.as_bytes());
    let name_type = oid(KRB5_PRINCIPAL_NAME);
    // SAFETY: valid buffers and out-pointers; the name is released by the
    // caller.
    let major = unsafe { (lib.import_name)(&mut minor, &mut text, &name_type, &mut name) };
    if major & ERROR_MASK != 0 {
        return Err(describe(lib, "gss_import_name", major, minor));
    }
    Ok(name)
}

fn release_name(lib: &Library, name: &mut Name) {
    if !name.is_null() {
        let mut minor = 0;
        // SAFETY: a name the library made.
        unsafe { (lib.release_name)(&mut minor, name) };
    }
}

/// Whether an established context's flags make it fit for GSS-TSIG: it
/// must protect integrity, and detect replays, or a captured signed
/// update could be applied again while its timestamp is fresh.
fn usable(flags: OmUint32) -> Result<(), String> {
    if flags & INTEG_FLAG == 0 {
        return Err("the context does not provide integrity".to_string());
    }
    if flags & REPLAY_FLAG == 0 {
        return Err("the client did not ask for replay detection".to_string());
    }
    Ok(())
}

/// Credentials to accept contexts with: the keys of a keytab.
pub struct Acceptor {
    cred: Cred,
}

// SAFETY: a credential handle may be used from any thread (MIT and
// Heimdal are thread-safe for distinct calls), and it is only released on
// drop.
unsafe impl Send for Acceptor {}
unsafe impl Sync for Acceptor {}

impl Acceptor {
    /// Accept with the keys in `keytab`; any of them, or only `principal`'s
    /// when one is given.
    pub fn new(keytab: &str, principal: Option<&str>) -> Result<Self, String> {
        let lib = library()?;
        let mut name: Name = match principal {
            Some(principal) => import_principal(lib, principal)?,
            None => std::ptr::null_mut(),
        };
        let key = CString::new("keytab").expect("no NUL");
        let value = CString::new(keytab).map_err(|_| "the keytab path has a NUL".to_string())?;
        let element = KeyValue {
            key: key.as_ptr(),
            value: value.as_ptr(),
        };
        let store = KeyValueSet {
            count: 1,
            elements: &element,
        };
        let mut minor = 0;
        let mut cred: Cred = std::ptr::null_mut();
        // SAFETY: valid name (or none), store and out-pointers.
        let major = unsafe {
            (lib.acquire_cred_from)(
                &mut minor,
                name,
                INDEFINITE,
                std::ptr::null_mut(),
                ACCEPT,
                &store,
                &mut cred,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        release_name(lib, &mut name);
        if major & ERROR_MASK != 0 {
            return Err(describe(lib, "gss_acquire_cred_from", major, minor));
        }
        Ok(Self { cred })
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        if let Ok(lib) = library() {
            let mut minor = 0;
            // SAFETY: a credential the library made, released once.
            unsafe { (lib.release_cred)(&mut minor, &mut self.cred) };
        }
    }
}

/// A security context, being established or ready.
pub struct Context {
    ctx: Ctx,
}

// SAFETY: a context is used by one call at a time (callers hold it behind
// a lock), and the library does not tie it to a thread.
unsafe impl Send for Context {}

/// What one step of establishing a context gave.
pub struct Step {
    /// The token to send the peer (may be empty).
    pub token: Vec<u8>,
    /// Whether the context is ready.
    pub complete: bool,
    /// Seconds the context stays valid, once complete.
    pub lifetime: Option<u32>,
    /// The initiator's principal, once an accepted context is complete.
    pub peer: Option<String>,
}

impl Context {
    /// A context to establish.
    pub fn new() -> Self {
        Self {
            ctx: std::ptr::null_mut(),
        }
    }

    /// Accept the next token from the initiator.
    pub fn accept(&mut self, acceptor: &Acceptor, token: &[u8]) -> Result<Step, String> {
        let lib = library()?;
        let mut minor = 0;
        let mut input = Buffer::borrowed(token);
        let mut source: Name = std::ptr::null_mut();
        let mut output = Buffer::empty();
        let mut flags: OmUint32 = 0;
        let mut lifetime: OmUint32 = 0;
        // SAFETY: valid context, credential, buffers and out-pointers.
        let major = unsafe {
            (lib.accept_sec_context)(
                &mut minor,
                &mut self.ctx,
                acceptor.cred,
                &mut input,
                std::ptr::null_mut(),
                &mut source,
                std::ptr::null_mut(),
                &mut output,
                &mut flags,
                &mut lifetime,
                std::ptr::null_mut(),
            )
        };
        let token = take_bytes(lib, &mut output);
        if major & ERROR_MASK != 0 {
            release_name(lib, &mut source);
            return Err(describe(lib, "gss_accept_sec_context", major, minor));
        }
        let complete = major & CONTINUE_NEEDED == 0;
        let peer = if complete && !source.is_null() {
            let mut text = Buffer::empty();
            // SAFETY: a name the library made; the buffer is released by
            // `take`.
            let shown =
                unsafe { (lib.display_name)(&mut minor, source, &mut text, std::ptr::null_mut()) };
            if shown & ERROR_MASK != 0 {
                release_name(lib, &mut source);
                return Err(describe(lib, "gss_display_name", shown, minor));
            }
            Some(take(lib, &mut text))
        } else {
            None
        };
        release_name(lib, &mut source);
        if complete {
            usable(flags)?;
        }
        Ok(Step {
            token,
            complete,
            lifetime: complete.then_some(lifetime),
            peer,
        })
    }

    /// Take the next step of establishing a context to `principal` with the
    /// caller's default Kerberos credentials (its ticket cache): `token` is
    /// the acceptor's last reply, empty at first.
    pub fn initiate(&mut self, principal: &str, token: &[u8]) -> Result<Step, String> {
        let lib = library()?;
        let mut target = import_principal(lib, principal)?;
        let mut minor = 0;
        let mut input = Buffer::borrowed(token);
        let mut output = Buffer::empty();
        let mut flags: OmUint32 = 0;
        let mut lifetime: OmUint32 = 0;
        let mech = oid(KRB5_MECH);
        // SAFETY: valid context, name, buffers and out-pointers.
        let major = unsafe {
            (lib.init_sec_context)(
                &mut minor,
                std::ptr::null_mut(),
                &mut self.ctx,
                target,
                &mech,
                MUTUAL_FLAG | REPLAY_FLAG | SEQUENCE_FLAG | INTEG_FLAG,
                0,
                std::ptr::null_mut(),
                &mut input,
                std::ptr::null_mut(),
                &mut output,
                &mut flags,
                &mut lifetime,
            )
        };
        release_name(lib, &mut target);
        let token = take_bytes(lib, &mut output);
        if major & ERROR_MASK != 0 {
            return Err(describe(lib, "gss_init_sec_context", major, minor));
        }
        let complete = major & CONTINUE_NEEDED == 0;
        Ok(Step {
            token,
            complete,
            lifetime: complete.then_some(lifetime),
            peer: None,
        })
    }

    /// The MIC of `message` under this (complete) context.
    pub fn sign(&mut self, message: &[u8]) -> Result<Vec<u8>, String> {
        let lib = library()?;
        let mut minor = 0;
        let mut input = Buffer::borrowed(message);
        let mut output = Buffer::empty();
        // SAFETY: a complete context and valid buffers.
        let major = unsafe { (lib.get_mic)(&mut minor, self.ctx, 0, &mut input, &mut output) };
        let mic = take_bytes(lib, &mut output);
        if major & ERROR_MASK != 0 {
            return Err(describe(lib, "gss_get_mic", major, minor));
        }
        Ok(mic)
    }

    /// Check `mic` over `message` under this (complete) context.
    pub fn verify(&mut self, message: &[u8], mic: &[u8]) -> Result<(), String> {
        let lib = library()?;
        let mut minor = 0;
        let mut input = Buffer::borrowed(message);
        let mut token = Buffer::borrowed(mic);
        // SAFETY: a complete context and valid buffers.
        let major = unsafe {
            (lib.verify_mic)(
                &mut minor,
                self.ctx,
                &mut input,
                &mut token,
                std::ptr::null_mut(),
            )
        };
        // A replayed or too-old token is refused too. One that skips ahead
        // or arrives late is not: a lost UDP update would otherwise leave
        // the context unusable.
        if major & ERROR_MASK != 0 || major & (DUPLICATE_TOKEN | OLD_TOKEN) != 0 {
            return Err(describe(lib, "gss_verify_mic", major, minor));
        }
        Ok(())
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        if self.ctx.is_null() {
            return;
        }
        if let Ok(lib) = library() {
            let mut minor = 0;
            // SAFETY: a context the library made, deleted once.
            unsafe { (lib.delete_sec_context)(&mut minor, &mut self.ctx, std::ptr::null_mut()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contexts_need_integrity_and_replay_detection() {
        assert!(usable(INTEG_FLAG | REPLAY_FLAG).is_ok());
        assert!(usable(INTEG_FLAG | REPLAY_FLAG | MUTUAL_FLAG | SEQUENCE_FLAG).is_ok());
        assert!(usable(INTEG_FLAG).is_err(), "no replay detection");
        assert!(
            usable(INTEG_FLAG | SEQUENCE_FLAG).is_err(),
            "no replay detection"
        );
        assert!(usable(REPLAY_FLAG).is_err(), "no integrity");
    }
}
