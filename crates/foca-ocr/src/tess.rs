//! Safe wrapper over the Tesseract 5 C API (`capi.h`), compiled only when the static libraries
//! are linked (`tesseract` feature on a supported target).

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::Path;
use std::ptr::NonNull;

use crate::{Gray, OcrError};

#[repr(C)]
struct TessBaseApi {
    _p: [u8; 0],
}

#[repr(C)]
struct EtextDesc {
    _p: [u8; 0],
}

type CancelFn = unsafe extern "C" fn(cancel_this: *mut c_void, words: c_int) -> bool;

/// `OEM_LSTM_ONLY`: the fast models carry only the LSTM network.
const OEM_LSTM_ONLY: c_int = 1;
/// `PSM_AUTO`: page segmentation without orientation detection.
const PSM_AUTO: c_int = 3;

extern "C" {
    fn TessVersion() -> *const c_char;
    fn TessBaseAPICreate() -> *mut TessBaseApi;
    fn TessBaseAPIDelete(handle: *mut TessBaseApi);
    fn TessBaseAPIInit2(
        handle: *mut TessBaseApi,
        datapath: *const c_char,
        language: *const c_char,
        oem: c_int,
    ) -> c_int;
    fn TessBaseAPISetPageSegMode(handle: *mut TessBaseApi, mode: c_int);
    fn TessBaseAPISetVariable(
        handle: *mut TessBaseApi,
        name: *const c_char,
        value: *const c_char,
    ) -> c_int;
    fn TessBaseAPISetImage(
        handle: *mut TessBaseApi,
        data: *const u8,
        width: c_int,
        height: c_int,
        bytes_per_pixel: c_int,
        bytes_per_line: c_int,
    );
    fn TessBaseAPISetSourceResolution(handle: *mut TessBaseApi, ppi: c_int);
    fn TessBaseAPIRecognize(handle: *mut TessBaseApi, monitor: *mut EtextDesc) -> c_int;
    fn TessBaseAPIGetUTF8Text(handle: *mut TessBaseApi) -> *mut c_char;
    fn TessBaseAPIMeanTextConf(handle: *mut TessBaseApi) -> c_int;
    fn TessBaseAPIClear(handle: *mut TessBaseApi);
    fn TessDeleteText(text: *const c_char);
    fn TessMonitorCreate() -> *mut EtextDesc;
    fn TessMonitorDelete(monitor: *mut EtextDesc);
    fn TessMonitorSetCancelFunc(monitor: *mut EtextDesc, f: CancelFn);
    fn TessMonitorSetCancelThis(monitor: *mut EtextDesc, this: *mut c_void);
    /// Leptonica: minimum severity of messages printed to stderr.
    fn setMsgSeverity(newsev: c_int) -> c_int;
}

/// Leptonica `L_SEVERITY_NONE`: Leptonica is built without codecs on purpose, so its notices
/// (PNG fallback to BMP for line images, no TIFF for a debug font) are noise; failures still
/// surface through Tesseract return codes.
const L_SEVERITY_NONE: c_int = 6;

/// Library version string (`5.5.5`).
pub fn version() -> String {
    // SAFETY: TessVersion returns a static NUL-terminated string.
    unsafe { CStr::from_ptr(TessVersion()) }
        .to_string_lossy()
        .into_owned()
}

/// One initialised Tesseract instance (models loaded once, reused for every page).
pub struct Tesseract {
    api: NonNull<TessBaseApi>,
}

// SAFETY: a TessBaseAPI may move between threads; it is never used from two threads at once
// because every method takes `&mut self`.
unsafe impl Send for Tesseract {}

impl Tesseract {
    /// Loads `<datapath>/<lang>.traineddata` for every `+`-joined language.
    pub fn new(datapath: &Path, langs: &str) -> Result<Self, OcrError> {
        let dp = CString::new(datapath.to_string_lossy().as_bytes())
            .map_err(|_| OcrError::Engine("bad data path".into()))?;
        let lg = CString::new(langs).map_err(|_| OcrError::Engine("bad language".into()))?;
        // SAFETY: sets a process-wide Leptonica integer; no pointers involved.
        unsafe { setMsgSeverity(L_SEVERITY_NONE) };
        // SAFETY: plain constructor; NULL is handled.
        let api = NonNull::new(unsafe { TessBaseAPICreate() })
            .ok_or_else(|| OcrError::Engine("TessBaseAPICreate failed".into()))?;
        let mut t = Self { api };
        // Before Init: a missing model is reported through the return code, not stderr.
        t.set_var("debug_file", "/dev/null");
        // SAFETY: valid handle and NUL-terminated strings that outlive the call.
        let rc =
            unsafe { TessBaseAPIInit2(t.api.as_ptr(), dp.as_ptr(), lg.as_ptr(), OEM_LSTM_ONLY) };
        if rc != 0 {
            return Err(OcrError::Engine(format!("cannot load models {langs}")));
        }
        // SAFETY: valid handle.
        unsafe { TessBaseAPISetPageSegMode(t.api.as_ptr(), PSM_AUTO) };
        t.set_var("debug_file", "/dev/null");
        Ok(t)
    }

    fn set_var(&mut self, name: &str, value: &str) {
        if let (Ok(n), Ok(v)) = (CString::new(name), CString::new(value)) {
            // SAFETY: valid handle and strings.
            unsafe { TessBaseAPISetVariable(self.api.as_ptr(), n.as_ptr(), v.as_ptr()) };
        }
    }

    /// Recognises one grayscale page. Returns the UTF-8 text and the mean word confidence
    /// (0-100). `cancel` is polled by Tesseract between words.
    pub fn recognize(
        &mut self,
        img: &Gray,
        ppi: u32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<(String, u8), OcrError> {
        if img.width == 0 || img.height == 0 {
            return Err(OcrError::Engine("empty image".into()));
        }
        let (w, h) = (
            c_int::try_from(img.width).map_err(|_| OcrError::TooLarge)?,
            c_int::try_from(img.height).map_err(|_| OcrError::TooLarge)?,
        );
        let needed = (img.width as usize)
            .checked_mul(img.height as usize)
            .ok_or(OcrError::TooLarge)?;
        if img.data.len() < needed {
            return Err(OcrError::Engine("short pixel buffer".into()));
        }
        let api = self.api.as_ptr();
        // SAFETY: the pixel buffer outlives SetImage..Clear (Tesseract copies it into a Pix).
        unsafe {
            TessBaseAPISetImage(api, img.data.as_ptr(), w, h, 1, w);
            TessBaseAPISetSourceResolution(api, ppi.min(i32::MAX as u32) as c_int);
        }
        let monitor = Monitor::new(&cancel)?;
        // SAFETY: valid handle and monitor; the monitor outlives the call.
        let rc = unsafe { TessBaseAPIRecognize(api, monitor.ptr.as_ptr()) };
        drop(monitor);
        if cancel() {
            // SAFETY: valid handle.
            unsafe { TessBaseAPIClear(api) };
            return Err(OcrError::Cancelled);
        }
        if rc != 0 {
            // SAFETY: valid handle.
            unsafe { TessBaseAPIClear(api) };
            return Err(OcrError::Engine("recognition failed".into()));
        }
        // SAFETY: valid handle; the returned string is freed with TessDeleteText below.
        let raw = unsafe { TessBaseAPIGetUTF8Text(api) };
        let text = if raw.is_null() {
            String::new()
        } else {
            // SAFETY: NUL-terminated string owned by Tesseract until TessDeleteText.
            let s = unsafe { CStr::from_ptr(raw) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: pointer came from TessBaseAPIGetUTF8Text.
            unsafe { TessDeleteText(raw) };
            s
        };
        // SAFETY: valid handle.
        let conf = unsafe { TessBaseAPIMeanTextConf(api) }.clamp(0, 100) as u8;
        // SAFETY: valid handle; drops the page image and results.
        unsafe { TessBaseAPIClear(api) };
        Ok((text, conf))
    }
}

impl Drop for Tesseract {
    fn drop(&mut self) {
        // SAFETY: the handle came from TessBaseAPICreate and is deleted once (End is implied).
        unsafe { TessBaseAPIDelete(self.api.as_ptr()) };
    }
}

/// `ETEXT_DESC` with a cancel callback that asks a Rust closure.
struct Monitor {
    ptr: NonNull<EtextDesc>,
}

unsafe extern "C" fn cancel_cb(this: *mut c_void, _words: c_int) -> bool {
    if this.is_null() {
        return false;
    }
    // SAFETY: `this` is the `&dyn Fn` passed in Monitor::new, alive for the whole Recognize.
    let f = unsafe { &*(this as *const &dyn Fn() -> bool) };
    // A panic must not unwind into C++.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(true)
}

impl Monitor {
    fn new(cancel: &&dyn Fn() -> bool) -> Result<Self, OcrError> {
        // SAFETY: plain constructor; NULL is handled.
        let ptr = NonNull::new(unsafe { TessMonitorCreate() })
            .ok_or_else(|| OcrError::Engine("TessMonitorCreate failed".into()))?;
        // SAFETY: valid monitor; the flag reference outlives the monitor (see recognize).
        unsafe {
            TessMonitorSetCancelFunc(ptr.as_ptr(), cancel_cb);
            let this = cancel as *const &dyn Fn() -> bool as *mut c_void;
            TessMonitorSetCancelThis(ptr.as_ptr(), this);
        }
        Ok(Self { ptr })
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        // SAFETY: created by TessMonitorCreate, deleted once.
        unsafe { TessMonitorDelete(self.ptr.as_ptr()) };
    }
}
