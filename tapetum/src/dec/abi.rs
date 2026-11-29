//! Calling conventions: known prototypes of C runtime / Win32 functions,
//! printf-style argument counting, call argument resolution and prototype
//! inference for functions of the binary.

use super::il::*;
use super::lift::Abi;
use crate::image::Image;
use std::collections::{HashMap, HashSet};

/// A machine word: the pointer width of the image being decompiled.
pub fn word() -> PType { PType::Int(super::il::ptr_width(), true) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PType {
    Void,
    /// Integer of `w` bytes, signed or not.
    Int(u8, bool),
    /// Pointer; `char *` when the flag is set.
    Ptr(bool),
    /// `char **`
    Strs,
    Float(u8),
}

impl PType {
    pub fn is_float(self) -> bool { matches!(self, PType::Float(_)) }
    pub fn width(self) -> u8 {
        match self { PType::Void => 0, PType::Int(w, _) => w, PType::Ptr(_) | PType::Strs => super::il::ptr_width(), PType::Float(w) => w }
    }
    pub fn c(self) -> &'static str {
        match self {
            PType::Void => "void",
            PType::Int(1, true) => "char", PType::Int(1, false) => "uint8_t",
            PType::Int(2, true) => "int16_t", PType::Int(2, false) => "uint16_t",
            // (x86-16: an int is 2 bytes)
            PType::Int(4, true) => if super::il::ptr_width() == 2 { "int32_t" } else { "int" }, PType::Int(4, false) => "uint32_t",
            PType::Int(_, true) => "int64_t", PType::Int(_, false) => "uint64_t",
            PType::Ptr(true) => "char *", PType::Ptr(false) => "void *", PType::Strs => "char **",
            PType::Float(4) => "float", PType::Float(_) => "double",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Proto {
    pub ret: PType,
    pub params: Vec<PType>,
    pub names: Vec<String>,
    pub varargs: bool,
    /// Index of the printf/scanf format parameter.
    pub format: Option<usize>,
    /// From the table (as opposed to inferred from the code).
    pub known: bool,
    /// scanf family: every variadic argument is a pointer.
    pub scanf: bool,
    /// A C++ class-scope function that may be a method: one more (`this`)
    /// parameter when the caller sets it.
    pub optional_this: bool,
    /// x86-32: leading parameters passed in ecx, edx (thiscall 1, fastcall 2).
    pub regs: u8,
}

fn parse_type(t: &str, lp64: bool) -> PType {
    let t = t.trim().trim_start_matches("const ").trim();
    // multi-word C types; `long` is 8 bytes on System V (LP64), 4 on Win64
    let words: Vec<&str> = t.split_whitespace().collect();
    if !t.ends_with('*') && words.len() > 1 || matches!(t, "long" | "unsigned") {
        let signed = !words.contains(&"unsigned");
        let longs = words.iter().filter(|w| **w == "long").count();
        if words.contains(&"double") { return PType::Float(8); }
        let w = if longs >= 2 { 8 } else if longs == 1 { if lp64 { 8 } else { 4 } }
            else if words.contains(&"char") { 1 } else if words.contains(&"short") { 2 } else { 4 };
        if words.iter().all(|w| matches!(*w, "unsigned" | "signed" | "long" | "int" | "short" | "char")) { return PType::Int(w, signed); }
    }
    if t.ends_with('*') {
        let base = t.trim_end_matches('*').trim();
        let depth = t.matches('*').count();
        if depth == 2 && base == "char" { return PType::Strs; }
        return PType::Ptr(depth == 1 && base == "char");
    }
    match t {
        "void" => PType::Void,
        "char" | "int8_t" => PType::Int(1, true),
        "uint8_t" | "BYTE" | "BOOLEAN" => PType::Int(1, false),
        "short" | "int16_t" => PType::Int(2, true),
        "uint16_t" | "WORD" | "wchar_t" => PType::Int(2, false),
        "int" | "int32_t" | "BOOL" | "LONG" | "errno_t" => PType::Int(4, true),
        "uint32_t" | "DWORD" | "UINT" | "ULONG" => PType::Int(4, false),
        "pid_t" | "mode_t" | "uid_t" | "gid_t" | "INT" | "LSTATUS" | "HRESULT" | "NTSTATUS" => PType::Int(4, true),
        "LCID" | "REGSAM" | "ACCESS_MASK" | "COLORREF" | "u_long" | "LCTYPE" => PType::Int(4, false),
        "SHORT" => PType::Int(2, true),
        "USHORT" | "u_short" | "ATOM" | "WCHAR" => PType::Int(2, false),
        "CHAR" => PType::Int(1, true),
        "UCHAR" => PType::Int(1, false),
        // pointer-sized
        "WPARAM" | "UINT_PTR" | "SOCKET" | "DWORD_PTR" | "size_t" | "uintptr_t" | "SIZE_T" | "ULONG_PTR" => PType::Int(super::il::ptr_width(), false),
        "ssize_t" | "ptrdiff_t" | "intptr_t" => word(),
        "UINT64" => PType::Int(8, false),
        "LPARAM" | "LRESULT" | "LONG_PTR" | "INT_PTR" => word(),
        "LONG64" | "INT64" => PType::Int(8, true),
        "int64_t" | "LONGLONG" | "off_t" | "time_t" | "__int64" => PType::Int(8, true),
        "uint64_t" | "DWORD64" | "ULONGLONG" => PType::Int(8, false),
        "double" => PType::Float(8),
        "float" => PType::Float(4),
        "HANDLE" | "LPVOID" | "PVOID" | "FILE" | "HMODULE" | "LPCVOID" | "FARPROC" | "HWND" | "HKEY" => PType::Ptr(false),
        "LPCSTR" | "LPSTR" => PType::Ptr(true),
        _ => PType::Ptr(false),
    }
}

/// Parse `ret name(type a, type b, ...)`.
pub fn parse_proto(decl: &str) -> Option<(String, Proto)> { parse_proto_abi(decl, false) }

/// `parse_proto` for System V (`lp64`: `long` is 8 bytes) or Win64.
pub fn parse_proto_abi(decl: &str, lp64: bool) -> Option<(String, Proto)> {
    let open = decl.find('(')?;
    let head = decl[..open].trim();
    let name_start = head.rfind(|c: char| c == ' ' || c == '*').map_or(0, |i| i + 1);
    let name = head[name_start..].to_string();
    let ret = parse_type(&head[..name_start], lp64);
    let inner = decl[open + 1..decl.rfind(')')?].trim();
    let mut p = Proto { ret, params: vec![], names: vec![], varargs: false, format: None, known: true, scanf: name.contains("scanf"), optional_this: false, regs: 0 };
    if inner != "void" && !inner.is_empty() {
        for part in inner.split(',') {
            let part = part.trim();
            if part == "..." { p.varargs = true; continue; }
            let cut = part.rfind(|c: char| c == ' ' || c == '*').map_or(0, |i| i + 1);
            let (ty, pname) = (&part[..cut], &part[cut..]);
            if pname == "format" || pname == "fmt" { p.format = Some(p.params.len()); }
            p.params.push(parse_type(ty, lp64));
            p.names.push(pname.to_string());
        }
    }
    // a format read through a va_list (vprintf family) has no arguments here
    if !p.varargs { p.format = None; }
    Some((name, p))
}

const KNOWN: &[&str] = &[
    "int main(int argc, char **argv, char **envp)",
    "int wmain(int argc, wchar_t **argv, wchar_t **envp)",
    "int printf(const char *format, ...)",
    "void std::__throw_out_of_range_fmt(const char *fmt, ...)",
    "void std::__throw_out_of_range(const char *s)",
    "void std::__throw_length_error(const char *s)",
    "void std::__throw_logic_error(const char *s)",
    "void std::__throw_invalid_argument(const char *s)",
    "void std::__throw_runtime_error(const char *s)",
    "void std::__throw_bad_alloc(void)",
    "void std::__throw_bad_array_new_length(void)",
    "void std::__throw_bad_cast(void)",
    "void std::__throw_system_error(int e)",
    "int fprintf(FILE *stream, const char *format, ...)",
    "int sprintf(char *buf, const char *format, ...)",
    "int snprintf(char *buf, size_t n, const char *format, ...)",
    "int _snprintf(char *buf, size_t n, const char *format, ...)",
    "int sprintf_s(char *buf, size_t n, const char *format, ...)",
    "int scanf(const char *format, ...)",
    "int sscanf(const char *str, const char *format, ...)",
    "int fscanf(FILE *stream, const char *format, ...)",
    "int vprintf(const char *format, void *args)",
    "int vfprintf(FILE *stream, const char *format, void *args)",
    "int puts(const char *s)",
    "int fputs(const char *s, FILE *stream)",
    "int putchar(int c)",
    "int fputc(int c, FILE *stream)",
    "int getchar(void)",
    "int fgetc(FILE *stream)",
    "char *fgets(char *s, int n, FILE *stream)",
    "FILE *fopen(const char *path, const char *mode)",
    "int fclose(FILE *stream)",
    "size_t fread(void *ptr, size_t size, size_t n, FILE *stream)",
    "size_t fwrite(const void *ptr, size_t size, size_t n, FILE *stream)",
    "int fflush(FILE *stream)",
    "int fseek(FILE *stream, long offset, int whence)",
    "long ftell(FILE *stream)",
    "void perror(const char *s)",
    "void *malloc(size_t size)",
    "void *calloc(size_t n, size_t size)",
    "void *realloc(void *ptr, size_t size)",
    "void free(void *ptr)",
    "void exit(int status)",
    "void _exit(int status)",
    "void abort(void)",
    "int atexit(void *fn)",
    "int strcmp(const char *a, const char *b)",
    "int strncmp(const char *a, const char *b, size_t n)",
    "int _stricmp(const char *a, const char *b)",
    "int strcasecmp(const char *a, const char *b)",
    "size_t strlen(const char *s)",
    "char *strcpy(char *dst, const char *src)",
    "char *strncpy(char *dst, const char *src, size_t n)",
    "char *strcat(char *dst, const char *src)",
    "char *strchr(const char *s, int c)",
    "char *strrchr(const char *s, int c)",
    "char *strstr(const char *s, const char *sub)",
    "char *strdup(const char *s)",
    "char *_strdup(const char *s)",
    "long strtol(const char *s, char **end, int base)",
    "size_t strtoul(const char *s, char **end, int base)",
    "int atoi(const char *s)",
    "long atol(const char *s)",
    "double atof(const char *s)",
    "void *memcpy(void *dst, const void *src, size_t n)",
    "void *memmove(void *dst, const void *src, size_t n)",
    "void *memset(void *dst, int c, size_t n)",
    "int memcmp(const void *a, const void *b, size_t n)",
    "void *memchr(const void *s, int c, size_t n)",
    "int open(const char *path, int flags, ...)",
    "int _open(const char *path, int flags, ...)",
    "int close(int fd)",
    "int _close(int fd)",
    "ssize_t read(int fd, void *buf, size_t n)",
    "int _read(int fd, void *buf, unsigned n)",
    "ssize_t write(int fd, const void *buf, size_t n)",
    "int _write(int fd, const void *buf, unsigned n)",
    "int fstat(int fd, void *st)",
    "int _fstat64i32(int fd, void *st)",
    "int _fstat64(int fd, void *st)",
    "int stat(const char *path, void *st)",
    "int setmode(int fd, int mode)",
    "int _setmode(int fd, int mode)",
    "off_t lseek(int fd, off_t offset, int whence)",
    "int isatty(int fd)",
    "int unlink(const char *path)",
    "char *getenv(const char *name)",
    "int rand(void)",
    "void srand(unsigned seed)",
    "time_t time(time_t *t)",
    "int clock_gettime(int clk, void *ts)",
    "int gettimeofday(void *tv, void *tz)",
    "void qsort(void *base, size_t n, size_t size, void *cmp)",
    "int *_errno(void)",
    "int *__errno_location(void)",
    "FILE *__acrt_iob_func(unsigned index)",
    "int __stdio_common_vfprintf(uint64_t options, FILE *stream, const char *format, void *locale, void *args)",
    "void __security_check_cookie(uintptr_t cookie)",
    "ssize_t __read_chk(int fd, void *buf, size_t n, size_t buflen)",
    "int __printf_chk(int flag, const char *format, ...)",
    "int __fprintf_chk(FILE *stream, int flag, const char *format, ...)",
    "int __sprintf_chk(char *buf, int flag, size_t len, const char *format, ...)",
    "int __snprintf_chk(char *buf, size_t n, int flag, size_t len, const char *format, ...)",
    "int __vfprintf_chk(FILE *stream, int flag, const char *format, void *args)",
    "int __vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, void *ap)",
    "int __vsprintf_chk(char *s, int flag, size_t slen, const char *format, void *ap)",
    "int __vprintf_chk(int flag, const char *format, void *ap)",
    "int __vasprintf_chk(char **s, int flag, const char *format, void *ap)",
    "int __asprintf_chk(char **s, int flag, const char *format, ...)",
    "int __dprintf_chk(int fd, int flag, const char *format, ...)",
    "int __vdprintf_chk(int fd, int flag, const char *format, void *ap)",
    "int vasprintf(char **s, const char *format, void *ap)",
    "int asprintf(char **s, const char *format, ...)",
    "int dprintf(int fd, const char *format, ...)",
    "void *__memcpy_chk(void *dst, const void *src, size_t n, size_t dstlen)",
    "void *__memmove_chk(void *dst, const void *src, size_t n, size_t dstlen)",
    "void *__memset_chk(void *dst, int c, size_t n, size_t dstlen)",
    "char *__strcpy_chk(char *dst, const char *src, size_t dstlen)",
    "char *__strcat_chk(char *dst, const char *src, size_t dstlen)",
    "char *__strncpy_chk(char *dst, const char *src, size_t n, size_t dstlen)",
    "int __isoc99_sscanf(const char *str, const char *format, ...)",
    "int __isoc99_scanf(const char *format, ...)",
    "int __isoc99_fscanf(FILE *stream, const char *format, ...)",
    "unsigned long strtoul(const char *s, char **end, int base)",
    "long long strtoll(const char *s, char **end, int base)",
    "double strtod(const char *s, char **end)",
    "int fileno(FILE *stream)",
    "int clock_gettime(int clk, void *ts)",
    "void *__cxa_allocate_exception(size_t size)",
    "void __cxa_free_exception(void *e)",
    "void *__cxa_begin_catch(void *e)",
    "void __cxa_end_catch(void)",
    "void __cxa_rethrow(void)",
    "void __cxa_throw(void *e, void *type, void *dtor)",
    "int __cxa_atexit(void *fn, void *arg, void *dso)",
    "int __cxa_guard_acquire(void *guard)",
    "void __cxa_guard_release(void *guard)",
    "void __cxa_guard_abort(void *guard)",
    "void __cxa_pure_virtual(void)",
    "void *__dynamic_cast(void *p, void *src, void *dst, ptrdiff_t hint)",
    "void _Unwind_Resume(void *e)",
    "int memcmp(const void *a, const void *b, size_t n)",
    "char *strerror(int e)",
    "int sprintf_s(char *buf, size_t n, const char *format, ...)",
    "int vsnprintf(char *buf, size_t n, const char *format, void *args)",
    "int vsprintf(char *buf, const char *format, void *args)",
    "int vsscanf(const char *str, const char *format, void *args)",
    "int __stack_chk_fail_local(void)",
    "void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)",
    "int munmap(void *addr, size_t len)",
    "int ioctl(int fd, unsigned long req, ...)",
    "int fcntl(int fd, int cmd, ...)",
    "pid_t getpid(void)",
    "int sigaction(int sig, const void *act, void *old)",
    "void *signal(int sig, void *handler)",
    "int pthread_mutex_lock(void *m)",
    "int pthread_mutex_unlock(void *m)",
    "int pthread_create(void *t, const void *attr, void *start, void *arg)",
    "int pthread_join(uint64_t t, void **ret)",
    "size_t fwrite_unlocked(const void *ptr, size_t size, size_t n, FILE *stream)",
    "char *setlocale(int category, const char *locale)",
    "void __stack_chk_fail(void)",
    "void _invalid_parameter_noinfo(void)",
    "void _invalid_parameter_noinfo_noreturn(void)",
    "int toupper(int c)",
    "int tolower(int c)",
    "int isspace(int c)",
    "int isdigit(int c)",
    "int isalpha(int c)",
    "double sqrt(double x)",
    "double pow(double x, double y)",
    "double floor(double x)",
    "double ceil(double x)",
    "double fabs(double x)",
    "double log(double x)",
    "double exp(double x)",
    "BOOL QueryPerformanceCounter(LONGLONG *count)",
    "BOOL QueryPerformanceFrequency(LONGLONG *freq)",
    "DWORD GetLastError(void)",
    "void SetLastError(DWORD code)",
    "HANDLE GetProcessHeap(void)",
    "LPVOID HeapAlloc(HANDLE heap, DWORD flags, SIZE_T size)",
    "BOOL HeapFree(HANDLE heap, DWORD flags, LPVOID mem)",
    "LPVOID HeapReAlloc(HANDLE heap, DWORD flags, LPVOID mem, SIZE_T size)",
    "SIZE_T HeapSize(HANDLE heap, DWORD flags, LPCVOID mem)",
    "LPVOID VirtualAlloc(LPVOID addr, SIZE_T size, DWORD type, DWORD protect)",
    "BOOL VirtualFree(LPVOID addr, SIZE_T size, DWORD type)",
    "BOOL VirtualProtect(LPVOID addr, SIZE_T size, DWORD protect, DWORD *old)",
    "BOOL CloseHandle(HANDLE h)",
    "HANDLE CreateFileA(LPCSTR name, DWORD access, DWORD share, LPVOID sa, DWORD disposition, DWORD flags, HANDLE tmpl)",
    "HANDLE CreateFileW(wchar_t *name, DWORD access, DWORD share, LPVOID sa, DWORD disposition, DWORD flags, HANDLE tmpl)",
    "BOOL ReadFile(HANDLE h, LPVOID buf, DWORD n, DWORD *read, LPVOID ov)",
    "BOOL WriteFile(HANDLE h, LPCVOID buf, DWORD n, DWORD *written, LPVOID ov)",
    "HANDLE GetStdHandle(DWORD id)",
    "DWORD GetFileType(HANDLE h)",
    "HMODULE GetModuleHandleA(LPCSTR name)",
    "HMODULE GetModuleHandleW(wchar_t *name)",
    "HMODULE LoadLibraryA(LPCSTR name)",
    "HMODULE LoadLibraryW(wchar_t *name)",
    "HMODULE LoadLibraryExW(wchar_t *name, HANDLE file, DWORD flags)",
    "FARPROC GetProcAddress(HMODULE module, LPCSTR name)",
    "BOOL FreeLibrary(HMODULE module)",
    "void ExitProcess(UINT code)",
    "BOOL TerminateProcess(HANDLE process, UINT code)",
    "HANDLE GetCurrentProcess(void)",
    "DWORD GetCurrentProcessId(void)",
    "DWORD GetCurrentThreadId(void)",
    "void Sleep(DWORD ms)",
    "DWORD GetTickCount(void)",
    "void GetSystemTimeAsFileTime(LPVOID ft)",
    "void InitializeSListHead(LPVOID head)",
    "BOOL IsDebuggerPresent(void)",
    "BOOL IsProcessorFeaturePresent(DWORD feature)",
    "LONG UnhandledExceptionFilter(LPVOID info)",
    "LPVOID SetUnhandledExceptionFilter(LPVOID filter)",
    "void RtlCaptureContext(LPVOID ctx)",
    "LPVOID RtlLookupFunctionEntry(DWORD64 pc, DWORD64 *base, LPVOID table)",
    "LPVOID RtlVirtualUnwind(DWORD type, DWORD64 base, DWORD64 pc, LPVOID entry, LPVOID ctx, LPVOID *data, DWORD64 *frame, LPVOID ptrs)",
    "void EnterCriticalSection(LPVOID cs)",
    "void LeaveCriticalSection(LPVOID cs)",
    "void InitializeCriticalSection(LPVOID cs)",
    "void DeleteCriticalSection(LPVOID cs)",
    "DWORD TlsAlloc(void)",
    "LPVOID TlsGetValue(DWORD index)",
    "BOOL TlsSetValue(DWORD index, LPVOID value)",
    "int MultiByteToWideChar(UINT cp, DWORD flags, LPCSTR s, int n, wchar_t *w, int nw)",
    "int WideCharToMultiByte(UINT cp, DWORD flags, wchar_t *w, int nw, LPSTR s, int n, LPCSTR def, BOOL *used)",
    "DWORD GetModuleFileNameW(HMODULE module, wchar_t *buf, DWORD n)",
    "DWORD GetModuleFileNameA(HMODULE module, LPSTR buf, DWORD n)",
    "int MessageBoxA(HWND hwnd, LPCSTR text, LPCSTR caption, UINT type)",
    "int MessageBoxW(HWND hwnd, wchar_t *text, wchar_t *caption, UINT type)",
    "void OutputDebugStringA(LPCSTR s)",
    "void OutputDebugStringW(wchar_t *s)",
    "DWORD WaitForSingleObject(HANDLE h, DWORD ms)",
    "BOOL SetEvent(HANDLE h)",
    "HANDLE CreateEventW(LPVOID sa, BOOL manual, BOOL initial, wchar_t *name)",
    "HANDLE CreateThread(LPVOID sa, SIZE_T stack, LPVOID start, LPVOID param, DWORD flags, DWORD *tid)",
    // common Win32 API (kernel32, user32, advapi32, ws2_32)
    "BOOL DeviceIoControl(HANDLE h, DWORD code, LPVOID in, DWORD insize, LPVOID out, DWORD outsize, DWORD *ret, LPVOID ov)",
    "BOOL GetExitCodeProcess(HANDLE h, DWORD *code)",
    "BOOL GetExitCodeThread(HANDLE h, DWORD *code)",
    "int LCMapStringEx(LPCWSTR locale, DWORD flags, LPCWSTR src, int srclen, LPWSTR dst, int dstlen, LPVOID ver, LPVOID reserved, LPARAM handle)",
    "int LCMapStringW(LCID locale, DWORD flags, LPCWSTR src, int srclen, LPWSTR dst, int dstlen)",
    "int CompareStringEx(LPCWSTR locale, DWORD flags, LPCWSTR s1, int n1, LPCWSTR s2, int n2, LPVOID ver, LPVOID reserved, LPARAM param)",
    "int CompareStringW(LCID locale, DWORD flags, LPCWSTR s1, int n1, LPCWSTR s2, int n2)",
    "int FindNLSStringEx(LPCWSTR locale, DWORD flags, LPCWSTR src, int srclen, LPCWSTR value, int valuelen, int *found, LPVOID ver, LPVOID reserved, LPARAM handle)",
    "BOOL CreateProcessW(LPCWSTR app, LPWSTR cmd, LPVOID pa, LPVOID ta, BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPVOID si, LPVOID pi)",
    "BOOL CreateProcessA(LPCSTR app, LPSTR cmd, LPVOID pa, LPVOID ta, BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPVOID si, LPVOID pi)",
    "BOOL CreateProcessAsUserW(HANDLE token, LPCWSTR app, LPWSTR cmd, LPVOID pa, LPVOID ta, BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPVOID si, LPVOID pi)",
    "DWORD GetFileSize(HANDLE h, DWORD *high)",
    "BOOL GetFileSizeEx(HANDLE h, LONGLONG *size)",
    "DWORD SetFilePointer(HANDLE h, LONG dist, LONG *high, DWORD method)",
    "BOOL SetFilePointerEx(HANDLE h, LONGLONG dist, LONGLONG *newpos, DWORD method)",
    "BOOL FlushFileBuffers(HANDLE h)",
    "BOOL SetEndOfFile(HANDLE h)",
    "BOOL DeleteFileW(LPCWSTR name)",
    "BOOL DeleteFileA(LPCSTR name)",
    "BOOL MoveFileExW(LPCWSTR from, LPCWSTR to, DWORD flags)",
    "BOOL MoveFileW(LPCWSTR from, LPCWSTR to)",
    "BOOL CopyFileW(LPCWSTR from, LPCWSTR to, BOOL failifexists)",
    "BOOL CreateDirectoryW(LPCWSTR path, LPVOID sa)",
    "BOOL CreateDirectoryA(LPCSTR path, LPVOID sa)",
    "BOOL RemoveDirectoryW(LPCWSTR path)",
    "DWORD GetFileAttributesW(LPCWSTR name)",
    "DWORD GetFileAttributesA(LPCSTR name)",
    "BOOL SetFileAttributesW(LPCWSTR name, DWORD attrs)",
    "BOOL GetFileAttributesExW(LPCWSTR name, int level, LPVOID info)",
    "HANDLE FindFirstFileW(LPCWSTR name, LPVOID data)",
    "HANDLE FindFirstFileA(LPCSTR name, LPVOID data)",
    "HANDLE FindFirstFileExW(LPCWSTR name, int level, LPVOID data, int op, LPVOID filter, DWORD flags)",
    "BOOL FindNextFileW(HANDLE h, LPVOID data)",
    "BOOL FindNextFileA(HANDLE h, LPVOID data)",
    "BOOL FindClose(HANDLE h)",
    "DWORD GetCurrentDirectoryW(DWORD len, LPWSTR buf)",
    "DWORD GetCurrentDirectoryA(DWORD len, LPSTR buf)",
    "BOOL SetCurrentDirectoryW(LPCWSTR path)",
    "DWORD GetTempPathW(DWORD len, LPWSTR buf)",
    "UINT GetTempFileNameW(LPCWSTR path, LPCWSTR prefix, UINT unique, LPWSTR name)",
    "DWORD GetFullPathNameW(LPCWSTR name, DWORD len, LPWSTR buf, LPWSTR *part)",
    "UINT GetSystemDirectoryW(LPWSTR buf, UINT size)",
    "UINT GetWindowsDirectoryW(LPWSTR buf, UINT size)",
    "DWORD GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD size)",
    "DWORD GetEnvironmentVariableA(LPCSTR name, LPSTR buf, DWORD size)",
    "BOOL SetEnvironmentVariableW(LPCWSTR name, LPCWSTR value)",
    "LPWSTR GetCommandLineW(void)",
    "LPSTR GetCommandLineA(void)",
    "LPWSTR GetEnvironmentStringsW(void)",
    "BOOL FreeEnvironmentStringsW(LPWSTR p)",
    "DWORD ExpandEnvironmentStringsW(LPCWSTR src, LPWSTR dst, DWORD size)",
    "HANDLE CreateFileMappingW(HANDLE h, LPVOID sa, DWORD prot, DWORD high, DWORD low, LPCWSTR name)",
    "LPVOID MapViewOfFile(HANDLE h, DWORD access, DWORD high, DWORD low, SIZE_T bytes)",
    "BOOL UnmapViewOfFile(LPCVOID p)",
    "HANDLE CreateMutexW(LPVOID sa, BOOL owner, LPCWSTR name)",
    "BOOL ReleaseMutex(HANDLE h)",
    "HANDLE CreateSemaphoreW(LPVOID sa, LONG initial, LONG max, LPCWSTR name)",
    "BOOL ReleaseSemaphore(HANDLE h, LONG count, LONG *prev)",
    "BOOL ResetEvent(HANDLE h)",
    "HANDLE CreateEventA(LPVOID sa, BOOL manual, BOOL initial, LPCSTR name)",
    "HANDLE OpenEventW(DWORD access, BOOL inherit, LPCWSTR name)",
    "DWORD WaitForMultipleObjects(DWORD n, HANDLE *h, BOOL all, DWORD ms)",
    "DWORD WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable)",
    "DWORD SleepEx(DWORD ms, BOOL alertable)",
    "HANDLE OpenProcess(DWORD access, BOOL inherit, DWORD pid)",
    "HANDLE OpenThread(DWORD access, BOOL inherit, DWORD tid)",
    "HANDLE GetCurrentThread(void)",
    "BOOL TerminateThread(HANDLE h, DWORD code)",
    "void ExitThread(DWORD code)",
    "DWORD ResumeThread(HANDLE h)",
    "DWORD SuspendThread(HANDLE h)",
    "BOOL DuplicateHandle(HANDLE sp, HANDLE h, HANDLE tp, HANDLE *out, DWORD access, BOOL inherit, DWORD opts)",
    "BOOL ReadProcessMemory(HANDLE p, LPCVOID addr, LPVOID buf, SIZE_T size, SIZE_T *read)",
    "BOOL WriteProcessMemory(HANDLE p, LPVOID addr, LPCVOID buf, SIZE_T size, SIZE_T *written)",
    "LPVOID VirtualAllocEx(HANDLE p, LPVOID addr, SIZE_T size, DWORD type, DWORD prot)",
    "BOOL VirtualFreeEx(HANDLE p, LPVOID addr, SIZE_T size, DWORD type)",
    "BOOL VirtualProtectEx(HANDLE p, LPVOID addr, SIZE_T size, DWORD prot, DWORD *old)",
    "SIZE_T VirtualQuery(LPCVOID addr, LPVOID info, SIZE_T len)",
    "SIZE_T VirtualQueryEx(HANDLE p, LPCVOID addr, LPVOID info, SIZE_T len)",
    "HANDLE CreateRemoteThread(HANDLE p, LPVOID sa, SIZE_T stack, LPVOID start, LPVOID param, DWORD flags, DWORD *tid)",
    "HANDLE HeapCreate(DWORD opts, SIZE_T initial, SIZE_T max)",
    "BOOL HeapDestroy(HANDLE h)",
    "LPVOID LocalAlloc(UINT flags, SIZE_T bytes)",
    "LPVOID LocalFree(LPVOID p)",
    "LPVOID GlobalAlloc(UINT flags, SIZE_T bytes)",
    "LPVOID GlobalFree(LPVOID p)",
    "LPVOID GlobalLock(LPVOID h)",
    "BOOL GlobalUnlock(LPVOID h)",
    "void GetSystemInfo(LPVOID info)",
    "void GetNativeSystemInfo(LPVOID info)",
    "void GetLocalTime(LPVOID st)",
    "void GetSystemTime(LPVOID st)",
    "BOOL FileTimeToSystemTime(LPCVOID ft, LPVOID st)",
    "BOOL SystemTimeToFileTime(LPCVOID st, LPVOID ft)",
    "BOOL FileTimeToLocalFileTime(LPCVOID ft, LPVOID lft)",
    "ULONGLONG GetTickCount64(void)",
    "DWORD GetVersion(void)",
    "BOOL GetVersionExW(LPVOID info)",
    "DWORD FormatMessageW(DWORD flags, LPCVOID src, DWORD id, DWORD lang, LPWSTR buf, DWORD size, LPVOID args)",
    "int lstrlenW(LPCWSTR s)",
    "int lstrlenA(LPCSTR s)",
    "int lstrcmpiW(LPCWSTR a, LPCWSTR b)",
    "int lstrcmpW(LPCWSTR a, LPCWSTR b)",
    "LPWSTR lstrcpyW(LPWSTR d, LPCWSTR s)",
    "UINT GetACP(void)",
    "UINT GetOEMCP(void)",
    "BOOL GetCPInfo(UINT cp, LPVOID info)",
    "BOOL IsValidCodePage(UINT cp)",
    "DWORD GetLogicalDrives(void)",
    "UINT GetDriveTypeW(LPCWSTR root)",
    "BOOL GetDiskFreeSpaceExW(LPCWSTR dir, LONGLONG *avail, LONGLONG *total, LONGLONG *free)",
    "BOOL GetComputerNameW(LPWSTR buf, DWORD *size)",
    "BOOL GetModuleHandleExW(DWORD flags, LPCWSTR name, HMODULE *mod)",
    "HRSRC FindResourceW(HMODULE m, LPCWSTR name, LPCWSTR type)",
    "HGLOBAL LoadResource(HMODULE m, HRSRC r)",
    "LPVOID LockResource(HGLOBAL h)",
    "DWORD SizeofResource(HMODULE m, HRSRC r)",
    "BOOL DisableThreadLibraryCalls(HMODULE m)",
    "HMODULE LoadLibraryExA(LPCSTR name, HANDLE file, DWORD flags)",
    "void RaiseException(DWORD code, DWORD flags, DWORD n, ULONG_PTR *args)",
    "BOOL InitializeCriticalSectionAndSpinCount(LPVOID cs, DWORD spin)",
    "BOOL InitializeCriticalSectionEx(LPVOID cs, DWORD spin, DWORD flags)",
    "BOOL TryEnterCriticalSection(LPVOID cs)",
    "void InitializeSRWLock(LPVOID l)",
    "void AcquireSRWLockExclusive(LPVOID l)",
    "void ReleaseSRWLockExclusive(LPVOID l)",
    "void AcquireSRWLockShared(LPVOID l)",
    "void ReleaseSRWLockShared(LPVOID l)",
    "BOOL SleepConditionVariableSRW(LPVOID cv, LPVOID l, DWORD ms, ULONG flags)",
    "void WakeAllConditionVariable(LPVOID cv)",
    "void WakeConditionVariable(LPVOID cv)",
    "DWORD FlsAlloc(LPVOID cb)",
    "LPVOID FlsGetValue(DWORD i)",
    "BOOL FlsSetValue(DWORD i, LPVOID v)",
    "BOOL FlsFree(DWORD i)",
    "BOOL TlsFree(DWORD i)",
    "LPVOID EncodePointer(LPVOID p)",
    "LPVOID DecodePointer(LPVOID p)",
    "BOOL GetStringTypeW(DWORD type, LPCWSTR s, int n, WORD *out)",
    "int GetLocaleInfoEx(LPCWSTR name, DWORD type, LPWSTR buf, int n)",
    "int GetUserDefaultLocaleName(LPWSTR buf, int n)",
    "BOOL SetStdHandle(DWORD id, HANDLE h)",
    "BOOL GetConsoleMode(HANDLE h, DWORD *mode)",
    "BOOL SetConsoleMode(HANDLE h, DWORD mode)",
    "BOOL WriteConsoleW(HANDLE h, LPCVOID buf, DWORD n, DWORD *written, LPVOID reserved)",
    "BOOL ReadConsoleW(HANDLE h, LPVOID buf, DWORD n, DWORD *read, LPVOID ctl)",
    "UINT GetConsoleOutputCP(void)",
    "UINT GetConsoleCP(void)",
    "BOOL SetConsoleCtrlHandler(LPVOID h, BOOL add)",
    "BOOL PeekNamedPipe(HANDLE h, LPVOID buf, DWORD size, DWORD *read, DWORD *avail, DWORD *left)",
    "BOOL CreatePipe(HANDLE *r, HANDLE *w, LPVOID sa, DWORD size)",
    "HANDLE CreateNamedPipeW(LPCWSTR name, DWORD mode, DWORD pmode, DWORD max, DWORD out, DWORD in, DWORD timeout, LPVOID sa)",
    "BOOL ConnectNamedPipe(HANDLE h, LPVOID ov)",
    "BOOL GetOverlappedResult(HANDLE h, LPVOID ov, DWORD *n, BOOL wait)",
    "BOOL CancelIo(HANDLE h)",
    "HANDLE CreateIoCompletionPort(HANDLE f, HANDLE port, ULONG_PTR key, DWORD threads)",
    "BOOL GetQueuedCompletionStatus(HANDLE port, DWORD *n, ULONG_PTR *key, LPVOID *ov, DWORD ms)",
    "BOOL PostQueuedCompletionStatus(HANDLE port, DWORD n, ULONG_PTR key, LPVOID ov)",
    "BOOL LockFileEx(HANDLE h, DWORD flags, DWORD res, DWORD low, DWORD high, LPVOID ov)",
    "BOOL UnlockFileEx(HANDLE h, DWORD res, DWORD low, DWORD high, LPVOID ov)",
    "BOOL GetFileInformationByHandle(HANDLE h, LPVOID info)",
    "BOOL GetFileTime(HANDLE h, LPVOID c, LPVOID a, LPVOID w)",
    "BOOL SetFileTime(HANDLE h, LPCVOID c, LPCVOID a, LPCVOID w)",
    "BOOL SetFileInformationByHandle(HANDLE h, int cls, LPVOID info, DWORD size)",
    "BOOL GetHandleInformation(HANDLE h, DWORD *flags)",
    "BOOL SetHandleInformation(HANDLE h, DWORD mask, DWORD flags)",
    "LRESULT SendMessageW(HWND h, UINT msg, WPARAM w, LPARAM l)",
    "LRESULT SendMessageA(HWND h, UINT msg, WPARAM w, LPARAM l)",
    "BOOL PostMessageW(HWND h, UINT msg, WPARAM w, LPARAM l)",
    "LRESULT DefWindowProcW(HWND h, UINT msg, WPARAM w, LPARAM l)",
    "LRESULT CallWindowProcW(LPVOID proc, HWND h, UINT msg, WPARAM w, LPARAM l)",
    "BOOL GetMessageW(LPVOID msg, HWND h, UINT min, UINT max)",
    "BOOL PeekMessageW(LPVOID msg, HWND h, UINT min, UINT max, UINT remove)",
    "BOOL TranslateMessage(LPCVOID msg)",
    "LRESULT DispatchMessageW(LPCVOID msg)",
    "void PostQuitMessage(int code)",
    "BOOL ShowWindow(HWND h, int cmd)",
    "BOOL UpdateWindow(HWND h)",
    "BOOL DestroyWindow(HWND h)",
    "HWND CreateWindowExW(DWORD ex, LPCWSTR cls, LPCWSTR name, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, LPVOID param)",
    "ATOM RegisterClassExW(LPCVOID wc)",
    "ATOM RegisterClassW(LPCVOID wc)",
    "HWND FindWindowW(LPCWSTR cls, LPCWSTR name)",
    "BOOL SetWindowTextW(HWND h, LPCWSTR s)",
    "int GetWindowTextW(HWND h, LPWSTR buf, int n)",
    "BOOL EnableWindow(HWND h, BOOL e)",
    "HWND GetDlgItem(HWND h, int id)",
    "BOOL EndDialog(HWND h, INT_PTR r)",
    "INT_PTR DialogBoxParamW(HINSTANCE inst, LPCWSTR tmpl, HWND parent, LPVOID proc, LPARAM init)",
    "BOOL GetClientRect(HWND h, LPVOID r)",
    "BOOL GetWindowRect(HWND h, LPVOID r)",
    "BOOL InvalidateRect(HWND h, LPCVOID r, BOOL erase)",
    "HDC GetDC(HWND h)",
    "int ReleaseDC(HWND h, HDC dc)",
    "HDC BeginPaint(HWND h, LPVOID ps)",
    "BOOL EndPaint(HWND h, LPCVOID ps)",
    "LONG_PTR SetWindowLongPtrW(HWND h, int idx, LONG_PTR v)",
    "LONG_PTR GetWindowLongPtrW(HWND h, int idx)",
    "HCURSOR LoadCursorW(HINSTANCE inst, LPCWSTR name)",
    "HICON LoadIconW(HINSTANCE inst, LPCWSTR name)",
    "int LoadStringW(HINSTANCE inst, UINT id, LPWSTR buf, int n)",
    "BOOL SetForegroundWindow(HWND h)",
    "HWND GetForegroundWindow(void)",
    "BOOL IsWindow(HWND h)",
    "BOOL IsWindowVisible(HWND h)",
    "BOOL KillTimer(HWND h, UINT_PTR id)",
    "UINT_PTR SetTimer(HWND h, UINT_PTR id, UINT ms, LPVOID proc)",
    "int GetSystemMetrics(int i)",
    "BOOL OpenClipboard(HWND h)",
    "BOOL CloseClipboard(void)",
    "HANDLE GetClipboardData(UINT fmt)",
    "HANDLE SetClipboardData(UINT fmt, HANDLE h)",
    "BOOL EmptyClipboard(void)",
    "int wsprintfW(LPWSTR buf, LPCWSTR format, ...)",
    "int wsprintfA(LPSTR buf, LPCSTR format, ...)",
    "SHORT GetAsyncKeyState(int vk)",
    "SHORT GetKeyState(int vk)",
    "DWORD GetWindowThreadProcessId(HWND h, DWORD *pid)",
    "BOOL EnumWindows(LPVOID proc, LPARAM l)",
    "LSTATUS RegOpenKeyExW(HKEY k, LPCWSTR sub, DWORD opts, REGSAM sam, HKEY *out)",
    "LSTATUS RegOpenKeyExA(HKEY k, LPCSTR sub, DWORD opts, REGSAM sam, HKEY *out)",
    "LSTATUS RegQueryValueExW(HKEY k, LPCWSTR name, DWORD *res, DWORD *type, BYTE *data, DWORD *size)",
    "LSTATUS RegQueryValueExA(HKEY k, LPCSTR name, DWORD *res, DWORD *type, BYTE *data, DWORD *size)",
    "LSTATUS RegSetValueExW(HKEY k, LPCWSTR name, DWORD res, DWORD type, BYTE *data, DWORD size)",
    "LSTATUS RegCloseKey(HKEY k)",
    "LSTATUS RegCreateKeyExW(HKEY k, LPCWSTR sub, DWORD res, LPWSTR cls, DWORD opts, REGSAM sam, LPVOID sa, HKEY *out, DWORD *disp)",
    "LSTATUS RegDeleteValueW(HKEY k, LPCWSTR name)",
    "LSTATUS RegDeleteKeyW(HKEY k, LPCWSTR sub)",
    "LSTATUS RegEnumKeyExW(HKEY k, DWORD i, LPWSTR name, DWORD *n, DWORD *res, LPWSTR cls, DWORD *ncls, LPVOID ft)",
    "LSTATUS RegEnumValueW(HKEY k, DWORD i, LPWSTR name, DWORD *n, DWORD *res, DWORD *type, BYTE *data, DWORD *ndata)",
    "LSTATUS RegGetValueW(HKEY k, LPCWSTR sub, LPCWSTR value, DWORD flags, DWORD *type, LPVOID data, DWORD *size)",
    "BOOL OpenProcessToken(HANDLE p, DWORD access, HANDLE *tok)",
    "BOOL GetTokenInformation(HANDLE tok, int cls, LPVOID info, DWORD len, DWORD *ret)",
    "BOOL LookupPrivilegeValueW(LPCWSTR sys, LPCWSTR name, LPVOID luid)",
    "BOOL AdjustTokenPrivileges(HANDLE tok, BOOL disable, LPVOID state, DWORD len, LPVOID prev, DWORD *ret)",
    "BOOL GetUserNameW(LPWSTR buf, DWORD *n)",
    "BOOL CryptAcquireContextW(ULONG_PTR *prov, LPCWSTR cont, LPCWSTR provname, DWORD type, DWORD flags)",
    "BOOL CryptGenRandom(ULONG_PTR prov, DWORD len, BYTE *buf)",
    "BOOL CryptReleaseContext(ULONG_PTR prov, DWORD flags)",
    "SC_HANDLE OpenSCManagerW(LPCWSTR m, LPCWSTR db, DWORD access)",
    "SC_HANDLE OpenServiceW(SC_HANDLE m, LPCWSTR name, DWORD access)",
    "BOOL CloseServiceHandle(SC_HANDLE h)",
    "BOOL StartServiceW(SC_HANDLE h, DWORD n, LPCWSTR *args)",
    "BOOL ControlService(SC_HANDLE h, DWORD ctl, LPVOID status)",
    "int WSAStartup(WORD ver, LPVOID data)",
    "int WSACleanup(void)",
    "int WSAGetLastError(void)",
    "SOCKET socket(int af, int type, int proto)",
    "int closesocket(SOCKET s)",
    "int connect(SOCKET s, LPCVOID addr, int len)",
    "int bind(SOCKET s, LPCVOID addr, int len)",
    "int listen(SOCKET s, int backlog)",
    "SOCKET accept(SOCKET s, LPVOID addr, int *len)",
    "int send(SOCKET s, LPCSTR buf, int len, int flags)",
    "int recv(SOCKET s, LPSTR buf, int len, int flags)",
    "int sendto(SOCKET s, LPCSTR buf, int len, int flags, LPCVOID to, int tolen)",
    "int recvfrom(SOCKET s, LPSTR buf, int len, int flags, LPVOID from, int *fromlen)",
    "int select(int n, LPVOID r, LPVOID w, LPVOID e, LPCVOID t)",
    "int setsockopt(SOCKET s, int level, int name, LPCSTR val, int len)",
    "int getsockopt(SOCKET s, int level, int name, LPSTR val, int *len)",
    "int ioctlsocket(SOCKET s, LONG cmd, ULONG *arg)",
    "int shutdown(SOCKET s, int how)",
    "u_short htons(u_short v)",
    "u_short ntohs(u_short v)",
    "u_long htonl(u_long v)",
    "u_long ntohl(u_long v)",
    "int getaddrinfo(LPCSTR node, LPCSTR svc, LPCVOID hints, LPVOID *res)",
    "void freeaddrinfo(LPVOID ai)",
    "LPVOID gethostbyname(LPCSTR name)",
    "int gethostname(LPSTR name, int len)",
    "ULONG inet_addr(LPCSTR s)",
];

pub struct Table { map: HashMap<String, Proto> }

impl Table {
    pub fn new() -> Table { Table::for_abi(false) }
    /// The table with C types sized for System V (`lp64`) or Win64.
    pub fn for_abi(lp64: bool) -> Table {
        let mut map = HashMap::new();
        for d in KNOWN { if let Some((n, p)) = parse_proto_abi(d, lp64) { map.insert(n, p); } }
        Table { map }
    }
    pub fn get(&self, name: &str) -> Option<&Proto> {
        let n = name.strip_prefix("__imp_").unwrap_or(name);
        let n = n.strip_suffix("@plt").unwrap_or(n);
        let n = n.split('@').next().unwrap_or(n);
        if let Some(p) = self.map.get(n) { return Some(p); }
        // a mangled C++ name: its qualified name (`std::__throw_out_of_range_fmt`)
        if n.starts_with("_Z") {
            if let Some(d) = crate::symbols_ext::demangle(n) {
                let q = d.split('(').next().unwrap_or(&d).trim();
                if let Some(p) = self.map.get(q) { return Some(p); }
            }
        }
        let trimmed = n.trim_start_matches('_');
        if trimmed.len() + 1 >= n.len() { if let Some(p) = self.map.get(trimmed) { return Some(p); } }
        None
    }
}

impl Default for Table { fn default() -> Self { Self::new() } }

/// Prototype of a C++ function from its decorated name: the parameter
/// count of the signature, plus `this` for constructors, destructors, const
/// and MSVC non-static members; other class-scope functions may take `this`.
pub fn cxx_proto(raw: &str) -> Option<Proto> {
    let n = raw.strip_suffix("@plt").unwrap_or(raw);
    let n = if n.starts_with("_Z") { n.split('@').next().unwrap_or(n) } else { n };
    if !(n.starts_with("_Z") || n.starts_with('?')) { return None; }
    let d = crate::symbols_ext::demangle(n)?;
    let close = d.rfind(')')?;
    let mut depth = 0i32;
    let mut open = None;
    for (i, c) in d[..=close].char_indices().rev() {
        match c { ')' | '>' => depth += 1, '(' | '<' => { depth -= 1; if depth == 0 && c == '(' { open = Some(i); break; } } _ => {} }
    }
    let open = open?;
    let inner = d[open + 1..close].trim();
    let head = &d[..open];
    let mut count = 0usize;
    let mut varargs = false;
    if !inner.is_empty() && inner != "void" {
        let mut dd = 0i32;
        count = 1;
        for c in inner.chars() {
            match c { '<' | '(' => dd += 1, '>' | ')' => dd -= 1, ',' if dd == 0 => count += 1, _ => {} }
        }
        if inner.ends_with("...") { varargs = true; count -= 1; }
    }
    // the name follows the return type: the last space outside template
    // arguments (`_M_insert<unsigned long>` has one inside)
    let mut depth = 0i32;
    let mut cut = 0;
    for (i, c) in head.char_indices() {
        match c { '<' | '(' => depth += 1, '>' | ')' => depth -= 1, ' ' if depth == 0 => cut = i + 1, _ => {} }
    }
    let name = &head[cut..];
    let segs: Vec<&str> = name.split("::").collect();
    let last = segs.last().copied().unwrap_or("");
    let ctor = segs.len() >= 2 && (last.starts_with('~') || segs[segs.len() - 2].split('<').next() == Some(last.split('<').next().unwrap_or("")));
    let msvc_member = d.starts_with("public:") || d.starts_with("protected:") || d.starts_with("private:");
    let method = ctor || d[close..].contains("const") || (msvc_member && !d.contains(" static "));
    let scoped = segs.len() >= 2;
    let total = count + method as usize;
    Some(Proto { ret: if ctor { PType::Void } else { word() }, params: vec![word(); total],
        names: (1..=total).map(|i| format!("a{i}")).collect(), varargs, format: None, known: false, scanf: false,
        optional_this: scoped && !method && !msvc_member,
        // x86: a member function takes `this` in ecx (thiscall)
        regs: (msvc_member && !d.contains(" static ") && !d.contains("__cdecl") && !d.contains("__stdcall")) as u8 })
}

/// Argument types a printf/scanf format string consumes (None if unparsable).
pub fn format_args(fmt: &[u8], scanf: bool) -> Option<Vec<PType>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < fmt.len() {
        if fmt[i] != b'%' { i += 1; continue; }
        i += 1;
        if i < fmt.len() && fmt[i] == b'%' { i += 1; continue; }
        // flags, width, precision
        while i < fmt.len() && b"-+ #0'".contains(&fmt[i]) { i += 1; }
        // scanf's `*`: read and discarded, no argument
        let suppressed = scanf && i < fmt.len() && fmt[i] == b'*';
        if suppressed { i += 1; }
        while i < fmt.len() && (fmt[i].is_ascii_digit() || fmt[i] == b'*' || fmt[i] == b'.') {
            if fmt[i] == b'*' && !scanf { out.push(PType::Int(4, true)); }
            i += 1;
        }
        let mut long = 0;
        while i < fmt.len() && b"hlLqjztI".contains(&fmt[i]) {
            if fmt[i] == b'l' || fmt[i] == b'q' || fmt[i] == b'j' || fmt[i] == b'z' || fmt[i] == b't' || fmt[i] == b'L' { long += 1; }
            if fmt[i] == b'I' {
                // MSVC I64 / I32
                if fmt[i + 1..].starts_with(b"64") { long = 2; i += 2; } else if fmt[i + 1..].starts_with(b"32") { i += 2; } else { long = 2; }
            }
            i += 1;
        }
        let Some(&c) = fmt.get(i) else { return None };
        i += 1;
        // scanf's character set `%[...]` (a `]` first is part of the set)
        if scanf && c == b'[' {
            if fmt.get(i) == Some(&b'^') { i += 1; }
            if fmt.get(i) == Some(&b']') { i += 1; }
            while i < fmt.len() && fmt[i] != b']' { i += 1; }
            if i >= fmt.len() { return None; }
            i += 1;
        }
        if suppressed { continue; }
        let t = if scanf { PType::Ptr(false) } else {
            match c {
                b'd' | b'i' | b'c' => if long > 0 { PType::Int(8, true) } else { PType::Int(4, true) },
                b'u' | b'x' | b'X' | b'o' => if long > 0 { PType::Int(8, false) } else { PType::Int(4, false) },
                b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => PType::Float(8),
                b's' => PType::Ptr(true),
                b'p' | b'n' | b'S' => PType::Ptr(false),
                _ => return None,
            }
        };
        out.push(t);
    }
    Some(out)
}

pub fn c_string(img: &Image, va: u64, max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for i in 0..max as u64 {
        let b = *img.va_bytes(va + i, 1)?.first()?;
        if b == 0 { return Some(out); }
        out.push(b);
    }
    None
}

/// A UTF-16 string of printable ASCII characters at `va` (two at least):
/// the wide literals of Windows code.
pub fn w_string(img: &Image, va: u64, max: usize) -> Option<Vec<u8>> {
    if !img.is_pe || va % 2 != 0 { return None; }
    let mut out = Vec::new();
    for i in 0..max as u64 {
        let b = img.va_bytes(va + 2 * i, 2)?;
        let c = u16::from_le_bytes([b[0], b[1]]);
        if c == 0 { return (out.len() >= 2).then_some(out); }
        if !(0x20..0x7f).contains(&c) && !matches!(c, 9 | 10 | 13) { return None; }
        out.push(c as u8);
    }
    None
}

/// Constants an expression may hold (through copies and phis).
fn const_values(f: &Func, e: &Expr) -> Vec<u64> {
    let mut defs: HashMap<VarId, &Stmt> = HashMap::new();
    for b in &f.blocks { for s in &b.stmts { for d in s.def() { defs.insert(d, s); } } }
    fn go(e: &Expr, defs: &HashMap<VarId, &Stmt>, seen: &mut HashSet<VarId>, out: &mut Vec<u64>) -> bool {
        match e {
            Expr::Const(c, _) => { out.push(*c); true }
            Expr::Var(v) => {
                if !seen.insert(*v) { return true; }
                match defs.get(v) {
                    Some(Stmt::Assign(_, e)) => go(e, defs, seen, out),
                    Some(Stmt::Phi(_, args)) => args.iter().all(|a| go(&Expr::Var(*a), defs, seen, out)),
                    _ => false,
                }
            }
            _ => false,
        }
    }
    let mut out = Vec::new();
    if go(e, &defs, &mut HashSet::new(), &mut out) { out.sort_unstable(); out.dedup(); out } else { vec![] }
}

/// The expression at an argument location is not set by the caller: the
/// location's entry value, or a value destroyed by an earlier call.
fn unset(f: &Func, e: &Expr, loc: Loc) -> bool {
    match e {
        Expr::Undef(_) => true,
        Expr::Var(v) => { let i = &f.vars[*v as usize]; i.version == 0 && i.loc == loc }
        _ => false,
    }
}

fn arg_loc(l: ArgLoc, abi: Abi) -> Loc {
    match l {
        ArgLoc::Gpr(i) => Loc::Gpr(abi.int_args()[i as usize]),
        ArgLoc::Xmm(i) => Loc::Xmm(i),
        ArgLoc::Stack(k) => Loc::Slot(i64::MAX - k as i64),
    }
}

/// Settle the arguments and results of every call.
pub fn resolve_calls(f: &mut Func, abi: Abi, img: &Image, proto_of: &mut dyn FnMut(&Call) -> Option<Proto>) {
    for bi in 0..f.blocks.len() {
        let mut i = 0;
        while i < f.blocks[bi].stmts.len() {
            let Stmt::Call(c) = &f.blocks[bi].stmts[i] else { i += 1; continue };
            if c.resolved { i += 1; continue; }
            let c = c.clone();
            let proto = proto_of(&c);
            let cand = |l: ArgLoc| c.arg_locs.iter().position(|x| *x == l).map(|p| c.args[p].clone());
            let mut args: Vec<(Expr, ArgLoc, PType)> = Vec::new();
            let int_n = abi.int_args().len() as u8;
            // x86: only the prototype's leading register parameters go in ecx, edx
            let reg_n = if abi.stack_args() { proto.as_ref().map_or(0, |p| p.regs) } else { int_n };
            let fl_n = abi.float_args();
            // the location of the n-th argument of type `t`
            let mut ni = 0u8;
            let mut nf = 0u8;
            let mut nstack = 0u32;
            let mut next_loc = |t: PType, pos: usize| -> ArgLoc {
                if abi.shared_slots() {
                    if pos < 4 { if t.is_float() { ArgLoc::Xmm(pos as u8) } else { ArgLoc::Gpr(pos as u8) } }
                    else { ArgLoc::Stack(pos as u32 - 4) }
                } else if t.is_float() {
                    if nf < fl_n { nf += 1; ArgLoc::Xmm(nf - 1) } else { nstack += 1; ArgLoc::Stack(nstack - 1) }
                } else if ni < reg_n { ni += 1; ArgLoc::Gpr(ni - 1) } else { nstack += 1; ArgLoc::Stack(nstack - 1) }
            };
            let mut ret = word();
            let mut ret_known = false;
            match &proto {
                Some(p) => {
                    let mut types = p.params.clone();
                    // a possible method: `this` when the next register was set here
                    if p.optional_this && types.len() < int_n as usize && c.written != u32::MAX && c.written & (1 << types.len()) != 0 {
                        types.push(word());
                    }
                    if p.varargs {
                        // an inferred variadic function: its last named parameter may be the format
                        let format = p.format.or_else(|| (!p.known && !p.params.is_empty()).then(|| p.params.len() - 1));
                        let fmt = format.and_then(|fi| {
                            let l = if abi.shared_slots() { if fi < 4 { ArgLoc::Gpr(fi as u8) } else { ArgLoc::Stack(fi as u32 - 4) } } else { ArgLoc::Gpr(fi as u8) };
                            let strings = cand(l).map(|e| const_values(f, &e)).unwrap_or_default();
                            // every string the format may be must consume the same arguments
                            // a wide format (`wsprintfW`) first: read narrow it stops after one character
                            let parsed: Vec<Option<Vec<PType>>> = strings.iter().map(|&a| w_string(img, a, 4096).or_else(|| c_string(img, a, 4096))
                                .filter(|s| p.known || s.iter().all(|&b| (0x20..0x7f).contains(&b) || matches!(b, 9 | 10 | 13)))
                                .and_then(|s| format_args(&s, p.scanf))).collect();
                            match parsed.first() {
                                Some(Some(first)) if parsed.iter().all(|x| x.as_ref() == Some(first)) => Some(first.clone()),
                                _ => None,
                            }
                        });
                        match fmt {
                            Some(extra) => types.extend(extra),
                            None => {
                                // unknown format: the integer registers set right before
                                // the call (a constant, or a value computed in this block)
                                let local: HashSet<VarId> = f.blocks[bi].stmts[..i].iter().flat_map(|s| s.def()).collect();
                                for pos in types.len()..(if abi.shared_slots() { 4 } else { int_n as usize }) {
                                    let l = ArgLoc::Gpr(pos as u8);
                                    let here = |e: &Expr| match e {
                                        Expr::Const(..) => true,
                                        Expr::Var(v) => local.contains(v),
                                        e => { let mut vs = Vec::new(); e.vars(&mut vs); !vs.is_empty() && vs.iter().all(|v| local.contains(v)) }
                                    };
                                    match cand(l) { Some(e) if !unset(f, &e, arg_loc(l, abi)) && here(&e) => types.push(word()), _ => break }
                                }
                            }
                        }
                    }
                    for (pos, t) in types.iter().enumerate() {
                        let l = next_loc(*t, pos);
                        let e = cand(l).unwrap_or(Expr::Undef(t.width().max(1)));
                        let e = match (*t, l) {
                            (PType::Int(w, _), ArgLoc::Gpr(_) | ArgLoc::Stack(_)) if w < 8 => Expr::Trunc(bx(e), w),
                            _ => e,
                        };
                        args.push((e, l, *t));
                    }
                    ret = p.ret;
                    ret_known = true;
                }
                None => {
                    // no prototype: the argument registers written in the
                    // call's block since the previous call (Ghidra-style)
                    let mut last = 0usize;
                    let slots = if abi.shared_slots() { 4 } else { int_n as usize };
                    // written before the block on every path (bits 16 and up):
                    // an argument when its value serves this call only (a
                    // temporary left in rdx is read elsewhere too)
                    let only_here = |e: &Option<Expr>| match e {
                        Some(Expr::Var(v)) => f.blocks.iter().map(|b| {
                            let mut n = 0;
                            for s in &b.stmts {
                                match s {
                                    Stmt::Phi(_, a) => n += a.iter().filter(|x| *x == v).count(),
                                    s => for x in s.exprs() { let mut vs = Vec::new(); x.vars(&mut vs); n += vs.iter().filter(|x| *x == v).count(); },
                                }
                            }
                            for x in b.term.exprs() { let mut vs = Vec::new(); x.vars(&mut vs); n += vs.iter().filter(|x| *x == v).count(); }
                            n
                        }).sum::<usize>() == 1,
                        _ => false,
                    };
                    let wrote = |bit: u32| c.written == u32::MAX || c.written & (1 << bit) != 0
                        || (c.written & (1 << (bit + 16)) != 0 && bit < 8 && only_here(&cand(ArgLoc::Gpr(bit as u8))));
                    // written in the block for sure (a copy of the entry value
                    // that propagation folded back still counts)
                    let exact = |bit: u32| c.written != u32::MAX && c.written & (1 << bit) != 0;
                    // a register holding the call's own target address (the
                    // vtable of `call [rdx + 0x40]`) is not an argument
                    let mut tv = Vec::new();
                    if !matches!(c.target, Expr::Var(_)) { c.target.vars(&mut tv); }
                    for pos in 0..slots {
                        let g = cand(ArgLoc::Gpr(pos as u8));
                        let target = matches!(&g, Some(Expr::Var(v)) if tv.contains(v));
                        let set = !target && wrote(pos as u32) && g.as_ref().is_some_and(|e| exact(pos as u32) && !matches!(e, Expr::Undef(_)) || !unset(f, e, arg_loc(ArgLoc::Gpr(pos as u8), abi)));
                        let xs = abi.shared_slots() && wrote(8 + pos as u32) && cand(ArgLoc::Xmm(pos as u8)).as_ref().is_some_and(|e| !unset(f, e, Loc::Xmm(pos as u8)));
                        if set || xs { last = pos + 1; }
                    }
                    for pos in 0..last {
                        let g = ArgLoc::Gpr(pos as u8);
                        let x = ArgLoc::Xmm(pos as u8);
                        let g_set = cand(g).as_ref().is_some_and(|e| !unset(f, e, arg_loc(g, abi)));
                        let x_set = cand(x).as_ref().is_some_and(|e| !unset(f, e, Loc::Xmm(pos as u8)));
                        let (gw, xw) = (exact(pos as u32), exact(8 + pos as u32));
                        let use_x = abi.shared_slots() && if gw != xw { xw && x_set } else { !g_set && x_set };
                        let l = if use_x { x } else { g };
                        args.push((cand(l).unwrap_or(Expr::Undef(8)), l, if use_x { PType::Float(8) } else { word() }));
                    }
                    // x86: arguments are pushed whatever ecx and edx hold
                    if last == slots || abi.stack_args() {
                        let mut k = 0;
                        while let Some(e) = cand(ArgLoc::Stack(k)) {
                            // a slot this function never wrote holds the caller's
                            // value, and a callee-saved register pushed there is a
                            // save: neither is an argument (a parameter register
                            // stored there is one, and so is a stack parameter
                            // passed on: its slot is above the return address)
                            let entry = matches!(&e, Expr::Var(v) if f.vars[*v as usize].version == 0
                                && (matches!(f.vars[*v as usize].loc, Loc::Slot(o) if o < abi.in_stack_base()) || abi.callee_saved(f.vars[*v as usize].loc)));
                            if entry || matches!(e, Expr::Undef(_)) { break; }
                            args.push((e, ArgLoc::Stack(k), word()));
                            k += 1;
                        }
                    }
                }
            }
            let Stmt::Call(cm) = &mut f.blocks[bi].stmts[i] else { unreachable!() };
            cm.args = args.iter().map(|a| a.0.clone()).collect();
            cm.arg_locs = args.iter().map(|a| a.1).collect();
            cm.arg_types = args.iter().map(|a| a.2).collect();
            cm.resolved = true;
            // results: the unused one becomes an undefined value
            let mut after = Vec::new();
            // rdx as a second result only for functions of unknown prototype
            if proto.as_ref().is_some_and(|p| p.known || p.ret == PType::Void) {
                if let Some(r) = cm.ret2.take() { after.push(Stmt::Assign(r, Expr::Undef(8))); }
            }
            if ret_known {
                let (keep_int, keep_f) = match ret { PType::Void => (false, false), PType::Float(_) => (false, true), _ => (true, false) };
                if !keep_int { if let Some(r) = cm.ret.take() { after.push(Stmt::Assign(r, Expr::Undef(8))); } }
                if !keep_f { if let Some(r) = cm.fret.take() { after.push(Stmt::Assign(r, Expr::Undef(16))); } }
                if let (true, Some(r)) = (keep_int, cm.ret) {
                    if ret.width() == 4 && f.vars[r as usize].w == 2 {
                        // x86-16: a 32-bit result in dx:ax
                        let t = f.next_tmp;
                        f.next_tmp += 1;
                        f.vars.push(VarInfo { loc: Loc::Tmp(t), version: 1, w: 4, float: false });
                        let r4 = (f.vars.len() - 1) as VarId;
                        cm.ret = Some(r4);
                        after.push(Stmt::Assign(r, Expr::Trunc(bx(Expr::Var(r4)), 2)));
                        if let Some(d) = cm.ret2.take() { after.push(Stmt::Assign(d, Expr::Trunc(bx(Expr::bin(BinOp::Shr, Expr::Var(r4), Expr::c(16, 1), 4)), 2))); }
                    } else if ret.width() == 4 && f.vars[r as usize].w == 8 {
                        // a 32-bit result was written by a 32-bit operation: rax
                        // is its zero extension
                        let t = f.next_tmp;
                        f.next_tmp += 1;
                        f.vars.push(VarInfo { loc: Loc::Tmp(t), version: 1, w: 4, float: false });
                        let r4 = (f.vars.len() - 1) as VarId;
                        cm.ret = Some(r4);
                        after.push(Stmt::Assign(r, Expr::Ext(false, bx(Expr::Var(r4)), 4, 8)));
                    } else {
                        f.vars[r as usize].w = ret.width().max(1);
                    }
                }
                if let (true, Some(r)) = (keep_f, cm.fret) { f.vars[r as usize].w = ret.width(); f.vars[r as usize].float = true; }
            }
            let n = after.len();
            for (k, s) in after.into_iter().enumerate() { f.blocks[bi].stmts.insert(i + 1 + k, s); }
            i += 1 + n;
        }
    }
}

/// Prototype of an analysed function: parameters are the argument
/// locations whose entry value is read; the result is the register that
/// carries a value computed here at every return.
/// `pair`: x86-16, the result is dx:ax (see `Program::returns_pair`).
pub fn infer(f: &Func, abi: Abi, pair: bool, callee_ret: &mut dyn FnMut(&Call) -> Option<PType>) -> Proto {
    let ret = return_type(f, callee_ret);
    let ret = if pair && !ret.is_float() { PType::Int(4, true) } else { ret };
    let mut used: HashSet<VarId> = HashSet::new();
    let mut phis: HashMap<VarId, Vec<VarId>> = HashMap::new();
    let mut tmp = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            if let Stmt::Phi(d, a) = s { phis.insert(*d, a.clone()); continue; }
            tmp.clear();
            for e in s.exprs() { e.vars(&mut tmp); }
            used.extend(tmp.iter().copied());
        }
        tmp.clear();
        match &b.term {
            // only the returned value reads parameters (its bytes returned:
            // a byte set in al keeps the rest of ax, which is not read)
            Term::Return(v) => {
                let pick = match ret { PType::Void => None, PType::Float(_) => v.get(1), _ => v.first() };
                if let Some(e) = pick { low_bytes(e, ret.width().min(abi.ptr())).vars(&mut tmp); }
                if pair { if let Some(d) = v.get(2) { d.vars(&mut tmp); } }
            }
            t => for e in t.exprs() { e.vars(&mut tmp); },
        }
        used.extend(tmp.iter().copied());
    }
    // a phi reads its inputs only when its own value is read
    let mut work: Vec<VarId> = used.iter().copied().filter(|v| phis.contains_key(v)).collect();
    while let Some(d) = work.pop() {
        for &a in &phis[&d] { if used.insert(a) && phis.contains_key(&a) { work.push(a); } }
    }
    // x86-16: ax is an argument register, and code sets its bytes apart
    // (`lodsb`, `mov al, …`): only the bytes the code reads count
    if abi.is16() { used = demanded(f, &ret, pair); }
    // Win64: one numbering for all (slot i is rcx/xmm0, then the stack);
    // System V: integers (6 registers then the stack) and floats apart
    let mut ints: Vec<Option<PType>> = vec![None; 16];
    let mut floats: Vec<Option<u8>> = vec![None; 8];
    let slot = abi.ptr() as i64;
    // x86: ecx (thiscall) or ecx and edx (fastcall) come before the stack
    // (x86-16: ax, dx, bx, cx in that order: Watcom, `_fastcall`)
    let regs: u8 = if abi.stack_args() {
        let read = |r: u8| used.iter().any(|v| { let i = &f.vars[*v as usize]; i.version == 0 && i.loc == Loc::Gpr(r) });
        abi.int_args().iter().rposition(|&r| read(r)).map_or(0, |p| p as u8 + 1)
    } else { 0 };
    for &v in &used {
        let i = &f.vars[v as usize];
        if i.version != 0 { continue; }
        let (pos, t) = match i.loc {
            Loc::Gpr(r) => match abi.int_args().iter().position(|&x| x == r) { Some(p) => (p, PType::Int(i.w.max(1), true)), None => continue },
            Loc::Xmm(x) if x < abi.float_args() => {
                let w = float_use_width(f, v);
                if abi.shared_slots() { (x as usize, PType::Float(w)) } else { floats[x as usize] = Some(floats[x as usize].map_or(w, |o: u8| o.max(w))); continue }
            }
            Loc::Slot(o) if o >= abi.in_stack_base() && (o - abi.in_stack_base()) % slot == 0 => {
                let k = ((o - abi.in_stack_base()) / slot) as usize;
                let base = match abi { Abi::Win64 => 4, Abi::SysV => 6, Abi::X86 | Abi::X16 { .. } => regs as usize };
                if base + k >= 16 { continue; }
                (base + k, word())
            }
            _ => continue,
        };
        if ints[pos].is_none() || !t.is_float() { ints[pos] = Some(t); }
    }
    // stack parameters left in memory (their address escapes) are read too
    // (by a function that returns: a landing pad's frame is its parent's,
    // the offsets above its stack pointer are that function's locals)
    let base = match abi { Abi::Win64 => 4, Abi::SysV => 6, Abi::X86 | Abi::X16 { .. } => regs as usize };
    // (nor code reading its caller's callee-saved registers: an out-of-line
    // part, in its parent's frame)
    // (64-bit code: a 32-bit function copies structures passed by value
    // field by field, leaving holes no argument fills)
    let returns = (!abi.stack_args() || abi.is16()) && f.blocks.iter().any(|b| matches!(b.term, Term::Return(_)))
        && !used.iter().any(|v| { let i = &f.vars[*v as usize]; i.version == 0 && i.loc != Loc::Gpr(4) && abi.callee_saved(i.loc) });
    // (in statements and branch conditions)
    for b in f.blocks.iter().filter(|_| returns) {
        for e in b.stmts.iter().flat_map(|st| st.exprs()).chain(b.term.exprs()) {
            e.walk(&mut |x| if let Expr::Load(a, lw) = x {
                if let Expr::StackAddr(o) = **a {
                    if o >= abi.in_stack_base() && (o - abi.in_stack_base()) % slot == 0 && *lw as i64 <= slot {
                        let k = base + ((o - abi.in_stack_base()) / slot) as usize;
                        if k < 16 && ints[k].is_none() { ints[k] = Some(word()); }
                    }
                }
            });
        }
    }
    let mut params = Vec::new();
    let n = ints.iter().rposition(|t| t.is_some()).map_or(0, |p| p + 1);
    for p in ints.iter().take(n) { params.push(p.unwrap_or(word())); }
    if !abi.shared_slots() {
        let nf = floats.iter().rposition(|x| x.is_some()).map_or(0, |p| p + 1);
        for x in floats.iter().take(nf) { params.push(PType::Float(x.unwrap_or(8))); }
    }
    // Win64 variadic functions spill the unnamed register arguments to their
    // home slots and keep them in memory (va_list walks them): the spills of
    // r9, r8… that stay as stores after promotion give the named count.
    let mut varargs = None;
    if abi.shared_slots() {
        let mut spilled = [false; 4];
        for b in &f.blocks {
            for s in &b.stmts {
                if let Stmt::Store(Expr::StackAddr(o), Expr::Var(v), 8) = s {
                    let i = &f.vars[*v as usize];
                    if let Loc::Gpr(r) = i.loc {
                        let k = abi.int_args().iter().position(|&x| x == r);
                        if i.version == 0 && k.is_some_and(|k| *o == 8 * (k as i64 + 1)) { spilled[k.unwrap()] = true; }
                    }
                }
            }
        }
        if spilled[3] {
            let mut first = 3;
            while first > 1 && spilled[first - 1] { first -= 1; }
            varargs = Some(first);
        }
    }
    if let Some(n) = varargs { params.truncate(n); while params.len() < n { params.push(word()); } }
    Proto { ret, names: (1..=params.len()).map(|i| format!("a{i}")).collect(), params, varargs: varargs.is_some(),
        format: None, known: false, scanf: false, optional_this: false, regs }
}

/// The variables some bytes of which the function reads: every operand of
/// a store, call, branch, and the bytes of the result returned, followed
/// back through the assignments and phis that make them (a byte mask per
/// variable: `(ax & 0xff00) | b` read as a byte reads `b` only).
fn demanded(f: &Func, ret: &PType, pair: bool) -> HashSet<VarId> {
    let mut defs: HashMap<VarId, &Stmt> = HashMap::new();
    for b in &f.blocks { for s in &b.stmts { if matches!(s, Stmt::Assign(..) | Stmt::Phi(..)) { for d in s.def() { defs.insert(d, s); } } } }
    let mut need: HashMap<VarId, u16> = HashMap::new();
    let mut work: Vec<VarId> = Vec::new();
    // the bytes below and up to the highest one asked (carries go up)
    fn upto(m: u16) -> u16 { if m == 0 { 0 } else { ((1u32 << (16 - m.leading_zeros())) - 1) as u16 } }
    fn walk(e: &Expr, m: u16, f: &Func, need: &mut HashMap<VarId, u16>, work: &mut Vec<VarId>) {
        if m == 0 { return; }
        match e {
            Expr::Var(v) => {
                let n = need.entry(*v).or_insert(0);
                if *n | m != *n { *n |= m; work.push(*v); }
            }
            Expr::Bin(BinOp::And, a, k, w) | Expr::Bin(BinOp::And, k, a, w) if k.as_const().is_some() => {
                let k = k.as_const().unwrap() & crate::dec::il::mask(*w);
                let km = (0..8).filter(|i| (k >> (8 * i)) & 0xff != 0).fold(0u16, |acc, i| acc | 1 << i);
                walk(a, m & km, f, need, work);
            }
            Expr::Bin(BinOp::Or | BinOp::Xor, a, b, _) => { walk(a, m, f, need, work); walk(b, m, f, need, work); }
            Expr::Ext(signed, x, from, _) => {
                let low = m & bytes(*from);
                let sign = if *signed && m & !bytes(*from) != 0 { 1 << (*from - 1) } else { 0 };
                walk(x, low | sign, f, need, work);
            }
            Expr::Trunc(x, w) => walk(x, m & bytes(*w), f, need, work),
            Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul, a, b, _) => { walk(a, upto(m), f, need, work); walk(b, upto(m), f, need, work); }
            _ => for c in children(e) { walk(c, u16::MAX, f, need, work); },
        }
    }
    fn children(e: &Expr) -> Vec<&Expr> {
        let mut out = Vec::new();
        match e {
            Expr::Const(..) | Expr::Var(_) | Expr::StackAddr(_) | Expr::Undef(_) => {}
            Expr::Load(a, _) | Expr::Un(_, a, _) | Expr::Ext(_, a, _, _) | Expr::Trunc(a, _) | Expr::Cond(_, a) => out.push(&**a),
            Expr::Bin(_, a, b, _) | Expr::Cmp(_, a, b, _) | Expr::LAnd(a, b) | Expr::LOr(a, b) => { out.push(&**a); out.push(&**b); }
            Expr::Flags(_, a, b, r, _) => { out.push(&**a); out.push(&**b); out.push(&**r); }
            Expr::Select(c, a, b, _) => { out.push(&**c); out.push(&**a); out.push(&**b); }
            Expr::Intrin(_, args, _) => out.extend(args.iter()),
        }
        out
    }
    for b in &f.blocks {
        for s in &b.stmts {
            if matches!(s, Stmt::Assign(..) | Stmt::Phi(..)) { continue; }
            for e in s.exprs() { walk(e, u16::MAX, f, &mut need, &mut work); }
        }
        match &b.term {
            Term::Return(v) => {
                let pick = match ret { PType::Void => None, PType::Float(_) => v.get(1), _ => v.first() };
                if let Some(e) = pick { walk(e, bytes(ret.width().clamp(1, 2)), f, &mut need, &mut work); }
                if pair { if let Some(d) = v.get(2) { walk(d, 3, f, &mut need, &mut work); } }
            }
            t => for e in t.exprs() { walk(e, u16::MAX, f, &mut need, &mut work); },
        }
    }
    while let Some(v) = work.pop() {
        let m = need[&v];
        match defs.get(&v) {
            Some(Stmt::Assign(_, e)) => walk(e, m, f, &mut need, &mut work),
            Some(Stmt::Phi(_, args)) => for a in args { walk(&Expr::Var(*a), m, f, &mut need, &mut work); },
            _ => {}
        }
    }
    need.into_iter().filter(|(_, m)| *m != 0).map(|(v, _)| v).collect()
}

fn bytes(w: u8) -> u16 { if w >= 16 { u16::MAX } else { (1u16 << w) - 1 } }

/// The expression whose low `w` bytes are those of `e`: a partial register
/// write `(r & ~mask) | x` keeps the old register only above `x`.
fn low_bytes(e: &Expr, w: u8) -> &Expr {
    if let Expr::Bin(BinOp::Or, a, b, rw) = e {
        if let Expr::Bin(BinOp::And, _, k, _) = &**a {
            let keep = k.as_const().unwrap_or(u64::MAX) & crate::dec::il::mask(*rw);
            if keep & crate::dec::il::mask(w) == 0 {
                if let Expr::Ext(false, x, from, _) = &**b { if *from >= w { return low_bytes(x, w); } }
                return low_bytes(b, w);
            }
        }
    }
    e
}

/// Width of a float variable as the operations that read it see it: 4 when
/// every use is single precision (`movss`, `addss`, `comiss`…), else 8.
fn float_use_width(f: &Func, v: VarId) -> u8 {
    let mut widths: Vec<u8> = Vec::new();
    // the width an operation reads its direct operand `v` at
    fn visit(e: &Expr, v: VarId, out: &mut Vec<u8>) {
        let direct = |x: &Expr| matches!(x, Expr::Var(y) if *y == v);
        e.walk(&mut |x| match x {
            Expr::Bin(_, a, b, w) | Expr::Cmp(_, a, b, w) if direct(a) || direct(b) => out.push(*w),
            Expr::Trunc(a, w) if direct(a) => out.push(*w),
            Expr::Flags(FlagOp::FCmp, a, b, _, w) if direct(a) || direct(b) => out.push(*w),
            _ => {}
        });
    }
    for b in &f.blocks {
        for s in &b.stmts {
            if let Stmt::Store(_, Expr::Var(y), w) = s { if *y == v { widths.push(*w); } }
            for e in s.exprs() { visit(e, v, &mut widths); }
        }
        for e in b.term.exprs() { visit(e, v, &mut widths); }
    }
    if !widths.is_empty() && widths.iter().all(|w| *w == 4) { 4 } else { 8 }
}

/// Width of the float value `e` returns: that of the operation that makes
/// it (through copies and phis), 8 when unknown.
fn float_def_width(e: &Expr, f: &Func, defs: &HashMap<VarId, &Stmt>, seen: &mut HashSet<VarId>, callee_ret: &mut dyn FnMut(&Call) -> Option<PType>) -> Option<u8> {
    match e {
        Expr::Var(v) => {
            if f.vars[*v as usize].version == 0 { return Some(float_use_width(f, *v)); }
            if !seen.insert(*v) { return None; }
            match defs.get(v) {
                Some(Stmt::Phi(_, args)) => args.iter().filter_map(|a| float_def_width(&Expr::Var(*a), f, defs, seen, callee_ret)).max(),
                Some(Stmt::Assign(_, x)) => float_def_width(x, f, defs, seen, callee_ret),
                Some(Stmt::Call(c)) => match callee_ret(c) { Some(PType::Float(w)) => Some(w), _ => None },
                _ => None,
            }
        }
        Expr::Bin(_, _, _, w) | Expr::Un(_, _, w) | Expr::Load(_, w) | Expr::Select(.., w) | Expr::Trunc(_, w) if matches!(w, 4 | 8) => Some(*w),
        Expr::Const(_, w) if matches!(w, 4 | 8) => Some(*w),
        _ => None,
    }
}

/// What the returns of `f` carry.
pub fn return_type(f: &Func, callee_ret: &mut dyn FnMut(&Call) -> Option<PType>) -> PType {
    let mut defs: HashMap<VarId, &Stmt> = HashMap::new();
    for b in &f.blocks { for s in &b.stmts { for d in s.def() { defs.insert(d, s); } } }
    // does `e` carry a value produced by this function (or a callee)?
    fn value(e: &Expr, f: &Func, defs: &HashMap<VarId, &Stmt>, seen: &mut HashSet<VarId>, callee_ret: &mut dyn FnMut(&Call) -> Option<PType>, float: bool) -> bool {
        match e {
            Expr::Undef(_) => false,
            Expr::Var(v) => {
                let info = &f.vars[*v as usize];
                // a pointer parameter handed back (`return this`, memcpy's
                // dest): integer argument registers of either convention
                // (x86: a stack parameter, the hidden pointer of a returned structure)
                if info.version == 0 { return !float && (matches!(info.loc, Loc::Gpr(1 | 2 | 6 | 7 | 8 | 9)) || matches!(info.loc, Loc::Slot(o) if o >= crate::dec::il::ptr_width() as i64 && crate::dec::il::ptr_width() < 8) || matches!(info.loc, Loc::Gpr(0 | 3)) && crate::dec::il::ptr_width() == 2); }
                if !seen.insert(*v) { return false; }
                match defs.get(v) {
                    Some(Stmt::Phi(_, args)) => args.iter().any(|a| value(&Expr::Var(*a), f, defs, seen, callee_ret, float)),
                    Some(Stmt::Assign(_, e)) => value(e, f, defs, seen, callee_ret, float),
                    Some(Stmt::Call(c)) => match callee_ret(c) {
                        Some(PType::Void) => false,
                        Some(t) => t.is_float() == float,
                        None => !float,
                    },
                    _ => true,
                }
            }
            _ => true,
        }
    }
    // a function that returns a value never returns rax untouched or
    // destroyed by a call on some path: then rax is a leftover
    fn reaches_entry(e: &Expr, f: &Func, defs: &HashMap<VarId, &Stmt>, seen: &mut HashSet<VarId>, entry: Loc) -> bool {
        match e {
            Expr::Undef(_) => true,
            Expr::Var(v) => {
                if f.vars[*v as usize].version == 0 { return f.vars[*v as usize].loc == entry; }
                if !seen.insert(*v) { return false; }
                match defs.get(v) {
                    Some(Stmt::Phi(_, args)) => args.iter().any(|a| reaches_entry(&Expr::Var(*a), f, defs, seen, entry)),
                    Some(Stmt::Assign(_, x)) => matches!(x, Expr::Var(_) | Expr::Undef(_)) && reaches_entry(x, f, defs, seen, entry),
                    _ => false,
                }
            }
            _ => false,
        }
    }
    // (x86-16: ax is the first register parameter; a function that reads
    // it and hands it back unchanged on some path returns it)
    let ax_param = crate::dec::il::ptr_width() == 2 && f.blocks.iter().any(|b| {
        let mut vs = Vec::new();
        for s in &b.stmts { if !matches!(s, Stmt::Phi(..)) { for e in s.exprs() { e.vars(&mut vs); } } }
        if !matches!(b.term, Term::Return(_)) { for e in b.term.exprs() { e.vars(&mut vs); } }
        vs.iter().any(|v| f.vars[*v as usize].version == 0 && f.vars[*v as usize].loc == Loc::Gpr(0))
    });
    let leftover = !ax_param && f.blocks.iter().any(|b| matches!(&b.term, Term::Return(v) if v.first().is_some_and(|a| reaches_entry(a, f, &defs, &mut HashSet::new(), Loc::Gpr(0)))));
    // the same for xmm0, which is also the first float parameter: returned
    // untouched it is a leftover only when nothing else reads it
    let xmm0_read = f.blocks.iter().any(|b| {
        let mut vs = Vec::new();
        for s in &b.stmts { if !matches!(s, Stmt::Phi(..)) { for e in s.exprs() { e.vars(&mut vs); } } }
        if !matches!(b.term, Term::Return(_)) { for e in b.term.exprs() { e.vars(&mut vs); } }
        vs.iter().any(|v| f.vars[*v as usize].version == 0 && f.vars[*v as usize].loc == Loc::Xmm(0))
    });
    let fentry = if xmm0_read { Loc::Flags } else { Loc::Xmm(0) };
    let fleftover = f.blocks.iter().any(|b| matches!(&b.term, Term::Return(v) if v.get(1).is_some_and(|x| reaches_entry(x, f, &defs, &mut HashSet::new(), fentry))));
    let mut int_w = 0u8;
    let mut any_int = false;
    let mut any_float = false;
    for b in &f.blocks {
        if let Term::Return(v) = &b.term {
            if let Some(x) = v.get(1) { if float_value(x, f, &defs, &mut HashSet::new(), callee_ret) { any_float = true; } }
            if let Some(a) = v.first() {
                if value(a, f, &defs, &mut HashSet::new(), callee_ret, false) {
                    any_int = true;
                    int_w = int_w.max(significant_width(a, f, &defs));
                }
            }
        }
    }
    // both carry a value: the result is computed last, and an integer made
    // from the float (`cvttsd2si eax, xmm0`) is the result
    let int_wins = any_float && !fleftover && any_int && !leftover && int_after_float(f);
    // rax often holds a leftover (a callee's BOOL) when xmm0 carries the result
    if any_float && !fleftover && !int_wins {
        // single precision when every float returned is made at 4 bytes
        let mut ws: Vec<u8> = Vec::new();
        for b in &f.blocks {
            if let Term::Return(v) = &b.term {
                if let Some(x) = v.get(1) { ws.push(float_def_width(x, f, &defs, &mut HashSet::new(), callee_ret).unwrap_or(8)); }
            }
        }
        PType::Float(if !ws.is_empty() && ws.iter().all(|w| *w == 4) { 4 } else { 8 })
    }
    // (no wider than the result register: a constant counts as 4 bytes)
    else if any_int && !leftover { PType::Int(int_w.max(1).min(crate::dec::il::ptr_width()), true) }
    else { PType::Void }
}

/// A table prototype and the one inferred from a function's code agree:
/// floats in the same places (parameters, result) and no more parameters
/// read than the table passes.
pub fn agrees(table: &Proto, code: &Proto) -> bool {
    let fl = |p: &Proto| p.params.iter().filter(|t| t.is_float()).count();
    let ints = |p: &Proto| p.params.iter().filter(|t| !t.is_float()).count();
    if (fl(table) > 0) != (fl(code) > 0) && !code.params.is_empty() { return false; }
    if !matches!(code.ret, PType::Void) && !matches!(table.ret, PType::Void) && table.ret.is_float() != code.ret.is_float() { return false; }
    table.varargs || ints(code) <= ints(table) && fl(code) <= fl(table)
}

/// At the returns, rax is set after xmm0 or from it: more returns say so
/// than the reverse.
fn int_after_float(f: &Func) -> bool {
    let mut pos: HashMap<VarId, (usize, usize)> = HashMap::new();
    for (bi, b) in f.blocks.iter().enumerate() { for (si, s) in b.stmts.iter().enumerate() { for d in s.def() { pos.insert(d, (bi, si)); } } }
    let (mut int_last, mut float_last) = (0, 0);
    for (bi, b) in f.blocks.iter().enumerate() {
        let Term::Return(v) = &b.term else { continue };
        let (Some(ea), Some(ex)) = (v.first(), v.get(1)) else { continue };
        // rax converted from xmm0's value (`cvttsd2si`; reading its bits,
        // as ceil() does, is not a result)
        let mut holds = false;
        ea.walk(&mut |y| if let Expr::Un(UnOp::FToSI, z, _) = y {
            let mut inside = false;
            z.walk(&mut |q| if q == ex { inside = true });
            if inside { holds = true; }
        });
        if holds && !matches!(ex, Expr::Const(..)) { int_last += 1; continue; }
        let (Expr::Var(a), Expr::Var(x)) = (ea, ex) else { continue };
        // two phis of the return block: each incoming pair
        let phi_args = |v: &VarId| pos.get(v).and_then(|&(b, i)| match &f.blocks[b].stmts[i] { Stmt::Phi(_, args) if b == bi => Some(args.clone()), _ => None });
        let pairs: Vec<(VarId, VarId, usize)> = match (phi_args(a), phi_args(x)) {
            (Some(pa), Some(px)) if pa.len() == px.len() => pa.into_iter().zip(px).enumerate().map(|(j, (p, q))| (p, q, f.blocks[bi].preds[j])).collect(),
            _ => vec![(*a, *x, bi)],
        };
        for (a, x, blk) in pairs {
            match (pos.get(&a), pos.get(&x)) {
                (Some(&(ab, ai)), Some(&(xb, xi))) if ab == xb => if ai > xi { int_last += 1 } else { float_last += 1 },
                (Some(&(ab, _)), Some(&(xb, _))) if ab == blk && xb != blk => int_last += 1,
                (Some(&(ab, _)), Some(&(xb, _))) if xb == blk && ab != blk => float_last += 1,
                _ => {}
            }
        }
    }
    int_last > float_last
}

/// A scalar floating-point result (not vector scratch left in xmm0).
fn float_value(e: &Expr, f: &Func, defs: &HashMap<VarId, &Stmt>, seen: &mut HashSet<VarId>, callee_ret: &mut dyn FnMut(&Call) -> Option<PType>) -> bool {
    // a value loaded into xmm and also stored or used as an integer is a
    // copy through the register (movq), not a double
    fn copied(f: &Func, v: VarId) -> bool {
        f.blocks.iter().any(|b| b.stmts.iter().any(|s| match s {
            Stmt::Phi(..) => false,
            Stmt::Store(_, Expr::Var(u), _) if *u == v => true,
            s => s.exprs().iter().any(|e| int_use(e, v)),
        }))
    }
    // `v` read outside a float operation
    fn int_use(e: &Expr, v: VarId) -> bool {
        match e {
            Expr::Var(_) => false,
            Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax, a, b, _)
            => (**a != Expr::Var(v) && int_use(a, v)) || (**b != Expr::Var(v) && int_use(b, v)),
            Expr::Cmp(cc, a, b, _) if cc.is_float() => (**a != Expr::Var(v) && int_use(a, v)) || (**b != Expr::Var(v) && int_use(b, v)),
            Expr::Un(UnOp::FToSI | UnOp::FSqrt | UnOp::FNeg | UnOp::FAbs | UnOp::FConv, a, _) => **a != Expr::Var(v) && int_use(a, v),
            Expr::Flags(FlagOp::FCmp, a, b, _, _) => (**a != Expr::Var(v) && int_use(a, v)) || (**b != Expr::Var(v) && int_use(b, v)),
            _ => {
                let mut tmp = e.clone();
                tmp.children_mut().into_iter().any(|c| *c == Expr::Var(v) || int_use(c, v))
            }
        }
    }
    match e {
        Expr::Bin(op, ..) => matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax),
        Expr::Un(op, ..) => matches!(op, UnOp::SIToF | UnOp::UIToF | UnOp::FConv | UnOp::FSqrt | UnOp::FNeg | UnOp::FAbs | UnOp::BitsToF),
        Expr::Load(_, w) => *w == 4 || *w == 8,
        Expr::Var(v) => {
            if f.vars[*v as usize].version == 0 || !seen.insert(*v) { return false; }
            match defs.get(v) {
                // a merge with a vector operation's result is SIMD scratch
                Some(Stmt::Phi(_, args)) => {
                    let vector = args.iter().any(|a| matches!(defs.get(a), Some(Stmt::Assign(_, Expr::Intrin(..)))));
                    !vector && args.iter().any(|a| float_value(&Expr::Var(*a), f, defs, seen, callee_ret))
                }
                Some(Stmt::Assign(_, x @ (Expr::Load(..) | Expr::Un(UnOp::BitsToF, ..)))) => float_value(x, f, defs, seen, callee_ret) && !copied(f, *v),
                Some(Stmt::Assign(_, e)) => float_value(e, f, defs, seen, callee_ret),
                Some(Stmt::Call(c)) => matches!(callee_ret(c), Some(PType::Float(_))),
                _ => false,
            }
        }
        _ => false,
    }
}

/// Width of the meaningful part of a returned value (eax-only writes are 4).
fn significant_width(e: &Expr, f: &Func, defs: &HashMap<VarId, &Stmt>) -> u8 {
    sig_width(e, f, defs, &mut HashSet::new())
}

fn sig_width(e: &Expr, f: &Func, defs: &HashMap<VarId, &Stmt>, seen: &mut HashSet<VarId>) -> u8 {
    match e {
        // a boolean widened (setcc + movzx): the width it was widened to
        Expr::Ext(false, x, _, _) if x.is_bool() => 4,
        Expr::Ext(false, _, from, _) => *from,
        Expr::Const(c, _) if *c <= u32::MAX as u64 => 4,
        // a partial register write: `mov al, 1` is (rax & ~0xff) | 1
        Expr::Bin(BinOp::Or, a, _, w) => match &**a {
            Expr::Bin(BinOp::And, _, k, _) => match k.as_const().map(|k| !k & crate::dec::il::mask(*w)) {
                Some(0xff) => 1,
                Some(0xffff) => 2,
                _ => e.width(&f.vars),
            },
            _ => e.width(&f.vars),
        },
        Expr::Bin(BinOp::And, _, k, w) => match k.as_const() {
            Some(0xff) => 1,
            Some(0xffff) => 2,
            Some(0xffff_ffff) => 4,
            // `xor al, al`: the low byte cleared
            Some(k) if !k & crate::dec::il::mask(*w) == 0xff => 1,
            Some(k) if !k & crate::dec::il::mask(*w) == 0xffff => 2,
            _ => e.width(&f.vars),
        },
        Expr::Var(v) => {
            if !seen.insert(*v) { return 1; }
            match defs.get(v) {
                Some(Stmt::Assign(_, x)) => sig_width(x, f, defs, seen),
                // a merge of values: the widest
                Some(Stmt::Phi(_, args)) => args.iter().map(|a| sig_width(&Expr::Var(*a), f, defs, seen)).max().unwrap_or(8),
                _ => f.vars[*v as usize].w,
            }
        }
        _ => e.width(&f.vars),
    }
}

#[cfg(test)]
mod type_tests {
    use super::*;

    #[test]
    fn format_arguments() {
        // scanf: `%*s` reads without storing, `%[a-z]` is one argument
        assert_eq!(format_args(b"%*s %d", true).map(|v| v.len()), Some(1));
        assert_eq!(format_args(b"%[a-z]%*[ ]%5[^]x]", true).map(|v| v.len()), Some(2));
        // printf: `%*d` takes the width too
        assert_eq!(format_args(b"%*d %s %%", false).map(|v| v.len()), Some(3));
    }

    #[test]
    fn long_follows_the_abi_and_multiword_types_parse() {
        let (_, p) = parse_proto_abi("long strtol(const char *s, char **end, int base)", true).unwrap();
        assert!(matches!(p.ret, PType::Int(8, true)));
        let (_, p) = parse_proto_abi("long strtol(const char *s, char **end, int base)", false).unwrap();
        assert!(matches!(p.ret, PType::Int(4, true)));
        let (_, p) = parse_proto_abi("unsigned long long strtoull(const char *s, char **end, int base)", false).unwrap();
        assert!(matches!(p.ret, PType::Int(8, false)));
        let (_, p) = parse_proto_abi("unsigned char f(unsigned short a, signed char b, unsigned int c)", true).unwrap();
        assert!(matches!(p.ret, PType::Int(1, false)) && matches!(p.params[..], [PType::Int(2, false), PType::Int(1, true), PType::Int(4, false)]));
    }
}
