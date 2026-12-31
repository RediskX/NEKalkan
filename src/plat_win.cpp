// NEKalkan — слой над ОС: Windows x64/x86 без windows.h.
#include "plat.h"
#include "codec.h"

typedef void* HANDLE;
typedef unsigned long DWORD;
typedef int BOOL;
typedef unsigned short WCHAR;

extern "C" {
__declspec(dllimport) HANDLE __stdcall GetProcessHeap();
__declspec(dllimport) void* __stdcall HeapAlloc(HANDLE, DWORD, size_t);
__declspec(dllimport) void* __stdcall HeapReAlloc(HANDLE, DWORD, void*, size_t);
__declspec(dllimport) BOOL __stdcall HeapFree(HANDLE, DWORD, void*);
__declspec(dllimport) HANDLE __stdcall CreateFileW(const WCHAR*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE, void*, DWORD, DWORD*, void*);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) BOOL __stdcall GetFileSizeEx(HANDLE, long long*);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE);
__declspec(dllimport) DWORD __stdcall GetFileAttributesW(const WCHAR*);
__declspec(dllimport) void __stdcall GetSystemTimeAsFileTime(unsigned long long*);
__declspec(dllimport) void __stdcall OutputDebugStringA(const char*);
__declspec(dllimport) int __stdcall MultiByteToWideChar(unsigned, DWORD, const char*, int, WCHAR*, int);
__declspec(dllimport) int __stdcall WideCharToMultiByte(unsigned, DWORD, const WCHAR*, int, char*, int, const char*, BOOL*);
__declspec(dllimport) BOOL __stdcall FileTimeToSystemTime(const unsigned long long*, unsigned short*);
__declspec(dllimport) BOOL __stdcall SystemTimeToTzSpecificLocalTime(const void*, const unsigned short*, unsigned short*);
__declspec(dllimport) unsigned char __stdcall SystemFunction036(void*, unsigned long);  // RtlGenRandom (advapi32)
__declspec(dllimport) void* __stdcall VirtualAlloc(void*, size_t, DWORD, DWORD);
__declspec(dllimport) BOOL __stdcall VirtualProtect(void*, size_t, DWORD, DWORD*);
__declspec(dllimport) BOOL __stdcall VirtualFree(void*, size_t, DWORD);
__declspec(dllimport) void* __stdcall LoadLibraryW(const WCHAR*);
__declspec(dllimport) void* __stdcall GetProcAddress(void*, const char*);
}

namespace nek {

#ifdef NEK_GUARD_HEAP
// Отладочная куча для тестов (tools/build.ps1 -Guard): каждый блок — отдельные страницы, сразу за концом блока стоит
// недоступная страница (выход за границу вверх — исключение доступа), освобождённая память отключается (use-after-free — исключение).
struct GuardHdr { void* base; size_t n; };
static long g_live = 0;
static const size_t kPage = 4096;

void* plat_alloc(size_t n) {
    size_t body = (n + sizeof(GuardHdr) + 7) & ~(size_t)7;
    size_t pages = (body + kPage - 1) / kPage * kPage;
    char* base = (char*)VirtualAlloc(0, pages + kPage, 0x3000 /*MEM_COMMIT|MEM_RESERVE*/, 0x04 /*PAGE_READWRITE*/);
    if (!base) return 0;
    DWORD old;
    VirtualProtect(base + pages, kPage, 0x01 /*PAGE_NOACCESS*/, &old);
    size_t user_off = pages - ((n + 7) & ~(size_t)7);          // блок заканчивается у границы страницы (с точностью до выравнивания 8)
    char* user = base + user_off;
    GuardHdr* h = (GuardHdr*)(user - sizeof(GuardHdr));
    h->base = base;
    h->n = n;
    __atomic_fetch_add(&g_live, 1, __ATOMIC_RELAXED);
    return user;
}
void plat_free(void* p) {
    if (!p) return;
    GuardHdr* h = (GuardHdr*)((char*)p - sizeof(GuardHdr));
    __atomic_fetch_sub(&g_live, 1, __ATOMIC_RELAXED);
    VirtualFree(h->base, 0, 0x4000 /*MEM_DECOMMIT*/);        // адреса не возвращаем: доступ после освобождения — исключение
}
long plat_live_allocs() { return g_live; }
void* plat_realloc(void* p, size_t n) {
    void* q = plat_alloc(n);
    if (!q) return 0;
    if (p) {
        GuardHdr* h = (GuardHdr*)((char*)p - sizeof(GuardHdr));
        memcpy(q, p, h->n < n ? h->n : n);
        plat_free(p);
    }
    return q;
}
#else
long plat_live_allocs() { return -1; }
void* plat_alloc(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
void* plat_realloc(void* p, size_t n) {
    return p ? HeapReAlloc(GetProcessHeap(), 0, p, n) : HeapAlloc(GetProcessHeap(), 0, n);
}
void plat_free(void* p) { HeapFree(GetProcessHeap(), 0, p); }
#endif

bool plat_random(void* buf, size_t n) {
    u8* p = (u8*)buf;
    while (n) {
        unsigned long chunk = n > 0x10000 ? 0x10000 : (unsigned long)n;
        if (!SystemFunction036(p, chunk)) return false;
        p += chunk;
        n -= chunk;
    }
    return true;
}

i64 plat_unix_time() {
    unsigned long long ft = 0;
    GetSystemTimeAsFileTime(&ft);                     // 100-нс интервалы от 1601-01-01
    return (i64)(ft / 10000000ULL) - 11644473600LL;
}

i64 plat_local_offset(i64 unix_utc) {
    unsigned long long ft = (unsigned long long)(unix_utc + 11644473600LL) * 10000000ULL;
    unsigned short utc[8], loc[8];
    if (!FileTimeToSystemTime(&ft, utc) || !SystemTimeToTzSpecificLocalTime(0, utc, loc)) return 0;
    DateTime d = {loc[0], loc[1], loc[3], loc[4], loc[5], loc[6]};
    return to_unix(d) - unix_utc;
}

// UTF-8 → UTF-16 (с завершающим нулём). Возвращает 0 при ошибке; освобождать xfree.
// Длинные абсолютные пути (≥ 248 символов) получают префикс \?\ — иначе Windows без манифеста отвергает путь длиннее MAX_PATH.
static WCHAR* utf8_to_wide(const char* s) {
    const WCHAR BS = 0x5C;
    int len = MultiByteToWideChar(65001, 0, s, -1, 0, 0);
    if (len <= 0) return 0;
    size_t extra = len >= 248 ? 8 : 0;
    WCHAR* w = (WCHAR*)xalloc(((size_t)len + extra) * sizeof(WCHAR));
    if (!w) return 0;
    if (MultiByteToWideChar(65001, 0, s, -1, w + extra, len) <= 0) { xfree(w); return 0; }
    if (extra) {
        WCHAR* body = w + extra;
        for (int i = 0; i < len; ++i) if (body[i] == '/') body[i] = BS;
        bool drive = len > 3 && body[1] == ':' && body[2] == BS && ((body[0] | 0x20) >= 'a' && (body[0] | 0x20) <= 'z');
        bool unc = len > 3 && body[0] == BS && body[1] == BS && body[2] != '?' && body[2] != '.';
        if (drive) {                                   // диск: X:, префикс "BS BS ? BS"
            w[0] = BS; w[1] = BS; w[2] = '?'; w[3] = BS;
            memmove(w + 4, body, (size_t)len * sizeof(WCHAR));
        } else if (unc) {                              // сетевой путь: префикс "BS BS ? BS UNC BS"
            w[0] = BS; w[1] = BS; w[2] = '?'; w[3] = BS; w[4] = 'U'; w[5] = 'N'; w[6] = 'C'; w[7] = BS;
            memmove(w + 8, body + 2, (size_t)(len - 2) * sizeof(WCHAR));
        } else {
            memmove(w, body, (size_t)len * sizeof(WCHAR));
        }
    }
    return w;
}

bool plat_read_file(const char* path, Bytes& out) {
    WCHAR* w = utf8_to_wide(path);
    if (!w) return false;
    HANDLE h = CreateFileW(w, 0x80000000u /*GENERIC_READ*/, 1 /*SHARE_READ*/, 0, 3 /*OPEN_EXISTING*/, 0x80, 0);
    xfree(w);
    if (h == (HANDLE)(~(size_t)0)) return false;
    long long size = 0;
    bool ok = GetFileSizeEx(h, &size) && size >= 0 && size < 0x7FFFFFF0LL;
    out.clear();
    if (ok) ok = out.reserve((size_t)size);
    size_t done = 0;
    while (ok && done < (size_t)size) {
        DWORD got = 0;
        DWORD want = (size_t)size - done > 0x100000 ? 0x100000 : (DWORD)((size_t)size - done);
        if (!ReadFile(h, out.p + done, want, &got, 0) || got == 0) { ok = false; break; }
        done += got;
    }
    if (ok) { out.n = (size_t)size; out.p[out.n] = 0; }
    CloseHandle(h);
    return ok;
}

bool plat_write_file(const char* path, Span data) {
    WCHAR* w = utf8_to_wide(path);
    if (!w) return false;
    HANDLE h = CreateFileW(w, 0x40000000u /*GENERIC_WRITE*/, 0, 0, 2 /*CREATE_ALWAYS*/, 0x80, 0);
    xfree(w);
    if (h == (HANDLE)(~(size_t)0)) return false;
    bool ok = true;
    size_t done = 0;
    while (ok && done < data.n) {
        DWORD put = 0;
        DWORD want = data.n - done > 0x100000 ? 0x100000 : (DWORD)(data.n - done);
        if (!WriteFile(h, data.p + done, want, &put, 0) || put == 0) { ok = false; break; }
        done += put;
    }
    CloseHandle(h);
    return ok;
}

bool plat_file_exists(const char* path) {
    WCHAR* w = utf8_to_wide(path);
    if (!w) return false;
    DWORD a = GetFileAttributesW(w);
    xfree(w);
    return a != 0xFFFFFFFFu && !(a & 0x10);
}

void plat_debug(const char* msg) { OutputDebugStringA(msg); }

bool plat_acp_from_wide(const u16* w, size_t n, Bytes& out) {
    out.clear();
    if (!n) return true;
    if (n > 0x3FFFFFFF) return false;
    BOOL used_default = 0;
    int len = WideCharToMultiByte(0 /*CP_ACP*/, 0, (const WCHAR*)w, (int)n, 0, 0, 0, &used_default);
    if (len <= 0 || used_default || !out.resize((size_t)len)) return false;
    used_default = 0;
    if (WideCharToMultiByte(0, 0, (const WCHAR*)w, (int)n, (char*)out.p, len, 0, &used_default) != len || used_default) { out.clear(); return false; }
    return true;
}

bool plat_acp_to_wide(Span in, Vec<u16>& out) {
    if (!in.n) return true;
    if (in.n > 0x3FFFFFFF) return false;
    int len = MultiByteToWideChar(0 /*CP_ACP*/, 0, (const char*)in.p, (int)in.n, 0, 0);
    if (len <= 0) return false;
    size_t base = out.n;
    if (!out.reserve(base + (size_t)len)) return false;
    if (MultiByteToWideChar(0, 0, (const char*)in.p, (int)in.n, (WCHAR*)(out.d + base), len) != len) return false;
    out.n = base + (size_t)len;
    return true;
}

// ---- HTTP/HTTPS POST через WinHTTP (динамическая загрузка winhttp.dll) -------------------------

namespace {

typedef void* HINTERNET;
typedef unsigned short INTERNET_PORT;

struct WinHttpApi {
    HINTERNET (__stdcall *Open)(const WCHAR*, DWORD, const WCHAR*, const WCHAR*, DWORD);
    BOOL (__stdcall *SetTimeouts)(HINTERNET, int, int, int, int);
    HINTERNET (__stdcall *Connect)(HINTERNET, const WCHAR*, INTERNET_PORT, DWORD);
    HINTERNET (__stdcall *OpenRequest)(HINTERNET, const WCHAR*, const WCHAR*, const WCHAR*, const WCHAR*, const WCHAR**, DWORD);
    BOOL (__stdcall *SetCredentials)(HINTERNET, DWORD, DWORD, const WCHAR*, const WCHAR*, void*);
    BOOL (__stdcall *SendRequest)(HINTERNET, const WCHAR*, DWORD, void*, DWORD, DWORD, size_t);
    BOOL (__stdcall *ReceiveResponse)(HINTERNET, void*);
    BOOL (__stdcall *QueryHeaders)(HINTERNET, DWORD, const WCHAR*, void*, DWORD*, DWORD*);
    BOOL (__stdcall *QueryDataAvailable)(HINTERNET, DWORD*);
    BOOL (__stdcall *ReadData)(HINTERNET, void*, DWORD, DWORD*);
    BOOL (__stdcall *CloseHandle)(HINTERNET);
};

static WinHttpApi g_wh;
static int g_wh_state = 0;  // 0 = не загружено, 1 = загружается, 2 = готово, -1 = недоступно

static const WinHttpApi* load_winhttp() {
    int st = __atomic_load_n(&g_wh_state, __ATOMIC_ACQUIRE);
    if (st == 2) return &g_wh;
    if (st < 0) return 0;
    int expected = 0;
    if (!__atomic_compare_exchange_n(&g_wh_state, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        while ((st = __atomic_load_n(&g_wh_state, __ATOMIC_ACQUIRE)) == 1) {}
        return st == 2 ? &g_wh : 0;
    }
    static const WCHAR kDll[] = {'w','i','n','h','t','t','p','.','d','l','l',0};
    void* mod = LoadLibraryW(kDll);
    if (!mod) { __atomic_store_n(&g_wh_state, -1, __ATOMIC_RELEASE); return 0; }
    WinHttpApi a;
    memset(&a, 0, sizeof(a));
    a.Open               = (decltype(a.Open))GetProcAddress(mod, "WinHttpOpen");
    a.SetTimeouts        = (decltype(a.SetTimeouts))GetProcAddress(mod, "WinHttpSetTimeouts");
    a.Connect            = (decltype(a.Connect))GetProcAddress(mod, "WinHttpConnect");
    a.OpenRequest        = (decltype(a.OpenRequest))GetProcAddress(mod, "WinHttpOpenRequest");
    a.SetCredentials     = (decltype(a.SetCredentials))GetProcAddress(mod, "WinHttpSetCredentials");
    a.SendRequest        = (decltype(a.SendRequest))GetProcAddress(mod, "WinHttpSendRequest");
    a.ReceiveResponse    = (decltype(a.ReceiveResponse))GetProcAddress(mod, "WinHttpReceiveResponse");
    a.QueryHeaders       = (decltype(a.QueryHeaders))GetProcAddress(mod, "WinHttpQueryHeaders");
    a.QueryDataAvailable = (decltype(a.QueryDataAvailable))GetProcAddress(mod, "WinHttpQueryDataAvailable");
    a.ReadData           = (decltype(a.ReadData))GetProcAddress(mod, "WinHttpReadData");
    a.CloseHandle        = (decltype(a.CloseHandle))GetProcAddress(mod, "WinHttpCloseHandle");
    if (!a.Open || !a.SetTimeouts || !a.Connect || !a.OpenRequest || !a.SetCredentials ||
        !a.SendRequest || !a.ReceiveResponse || !a.QueryHeaders || !a.QueryDataAvailable ||
        !a.ReadData || !a.CloseHandle) {
        __atomic_store_n(&g_wh_state, -1, __ATOMIC_RELEASE);
        return 0;
    }
    g_wh = a;
    __atomic_store_n(&g_wh_state, 2, __ATOMIC_RELEASE);
    return &g_wh;
}

static WCHAR* utf8_to_wide_plain(const char* s, int* out_chars = 0) {
    int len = MultiByteToWideChar(65001, 0, s, -1, 0, 0);
    if (len <= 0) return 0;
    WCHAR* w = (WCHAR*)xalloc((size_t)len * sizeof(WCHAR));
    if (!w) return 0;
    if (MultiByteToWideChar(65001, 0, s, -1, w, len) <= 0) { xfree(w); return 0; }
    if (out_chars) *out_chars = len - 1;
    return w;
}

static bool ascii_ieq_prefix(Span s, const char* pref) {
    size_t n = cstrlen(pref);
    if (s.n < n) return false;
    for (size_t i = 0; i < n; ++i) {
        u8 a = s.p[i], b = (u8)pref[i];
        if (a >= 'A' && a <= 'Z') a = (u8)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (u8)(b + 32);
        if (a != b) return false;
    }
    return true;
}

static bool parse_http_url(Span url, bool& https, Bytes& host, u16& port, Bytes& path) {
    while (url.n && (url.p[0] == ' ' || url.p[0] == '\t' || url.p[0] == '\r' || url.p[0] == '\n')) { url.p++; url.n--; }
    while (url.n && (url.p[url.n - 1] == ' ' || url.p[url.n - 1] == '\t' || url.p[url.n - 1] == '\r' || url.p[url.n - 1] == '\n')) url.n--;
    if (ascii_ieq_prefix(url, "http://")) {
        https = false; port = 80;
        url.p += 7; url.n -= 7;
    } else if (ascii_ieq_prefix(url, "https://")) {
        https = true; port = 443;
        url.p += 8; url.n -= 8;
    } else {
        return false;
    }
    size_t auth_end = url.n;
    for (size_t i = 0; i < url.n; ++i) {
        u8 c = url.p[i];
        if (c == '/' || c == '?' || c == '#') { auth_end = i; break; }
        if (c <= 0x20 || c == 0x7F) return false;
    }
    if (auth_end == 0) return false;
    Span auth(url.p, auth_end);
    Span rest(url.p + auth_end, url.n - auth_end);
    // Отрезаем #fragment
    for (size_t i = 0; i < rest.n; ++i) if (rest.p[i] == '#') { rest.n = i; break; }
    path.clear();
    if (rest.n == 0) {
        if (!path.append_str("/")) return false;
    } else if (rest.p[0] == '/') {
        if (!path.append(rest)) return false;
    } else {
        if (!path.push('/') || !path.append(rest)) return false;
    }

    host.clear();
    Span port_s;
    if (auth.p[0] == '[') {
        size_t close = 0;
        for (size_t i = 1; i < auth.n; ++i) if (auth.p[i] == ']') { close = i; break; }
        if (close <= 1) return false;
        if (!host.append(auth.p + 1, close - 1)) return false;
        if (close + 1 < auth.n) {
            if (auth.p[close + 1] != ':') return false;
            port_s = Span(auth.p + close + 2, auth.n - close - 2);
        }
    } else {
        size_t colon = auth.n;
        for (size_t i = 0; i < auth.n; ++i) {
            if (auth.p[i] == ':') {
                if (colon != auth.n) return false;
                colon = i;
            }
        }
        if (colon == 0) return false;
        if (!host.append(auth.p, colon)) return false;
        if (colon < auth.n) port_s = Span(auth.p + colon + 1, auth.n - colon - 1);
    }
    if (port_s.n) {
        u32 p = 0;
        for (size_t i = 0; i < port_s.n; ++i) {
            if (port_s.p[i] < '0' || port_s.p[i] > '9') return false;
            p = p * 10 + (u32)(port_s.p[i] - '0');
            if (p > 65535) return false;
        }
        if (p == 0) return false;
        port = (u16)p;
    }
    return host.n > 0;
}

}  // namespace

bool plat_http_post(Span url_utf8, Span content_type_utf8, Span body, const HttpProxy* proxy,
                    u32 timeout_ms, u32& status, Bytes& response) {
    status = 0;
    response.clear();
    if (body.n > 0x7FFFFFFFu) return false;

    bool https = false;
    u16 port = 80;
    Bytes host, path;
    if (!parse_http_url(url_utf8, https, host, port, path)) return false;

    const WinHttpApi* wh = load_winhttp();
    if (!wh) return false;

    WCHAR* w_host = utf8_to_wide_plain(host.cstr());
    WCHAR* w_path = utf8_to_wide_plain(path.cstr());
    if (!w_host || !w_path) { xfree(w_host); xfree(w_path); return false; }

    WCHAR* w_hdrs = 0;
    int hdr_len = 0;
    if (content_type_utf8.n) {
        Bytes hdr;
        if (!hdr.append_str("Content-Type: ") || !hdr.append(content_type_utf8) || !hdr.append_str("\r\n")) {
            xfree(w_host); xfree(w_path); return false;
        }
        w_hdrs = utf8_to_wide_plain(hdr.cstr(), &hdr_len);
        if (!w_hdrs) { xfree(w_host); xfree(w_path); return false; }
    }

    WCHAR* w_proxy = 0;
    WCHAR* w_puser = 0;
    WCHAR* w_ppass = 0;
    Bytes proxy_auth_hdr;
    HttpProxyMode pmode = proxy ? proxy->mode : PROXY_SYSTEM;
    if (pmode == PROXY_MANUAL && proxy && proxy->addr.n) {
        Span raw = proxy->addr;
        while (raw.n && (raw.p[0] == ' ' || raw.p[0] == '\t')) { raw.p++; raw.n--; }
        while (raw.n && (raw.p[raw.n - 1] == ' ' || raw.p[raw.n - 1] == '\t')) raw.n--;
        if (ascii_ieq_prefix(raw, "http://")) { raw.p += 7; raw.n -= 7; }
        else if (ascii_ieq_prefix(raw, "https://")) { raw.p += 8; raw.n -= 8; }
        for (size_t i = 0; i < raw.n; ++i) {
            if (raw.p[i] == '/' || raw.p[i] == '?' || raw.p[i] == '#') { raw.n = i; break; }
        }
        bool has_port = false;
        if (raw.n && raw.p[0] == '[') {
            for (size_t i = 1; i < raw.n; ++i) {
                if (raw.p[i] == ']') { has_port = (i + 1 < raw.n && raw.p[i + 1] == ':'); break; }
            }
        } else {
            for (size_t i = 0; i < raw.n; ++i) if (raw.p[i] == ':') { has_port = true; break; }
        }
        Bytes pstr;
        bool okp = raw.n > 0 && pstr.append(raw);
        if (okp && !has_port && proxy->port.n) okp = pstr.push(':') && pstr.append(proxy->port);
        if (okp) w_proxy = utf8_to_wide_plain(pstr.cstr());
        if (!w_proxy) { xfree(w_host); xfree(w_path); xfree(w_hdrs); return false; }
        if (proxy->auth && proxy->user.n) {
            Bytes u, pw, cred, cred_b64;
            if (!u.append(proxy->user) || !pw.append(proxy->pass) ||
                !(w_puser = utf8_to_wide_plain(u.cstr())) || !(w_ppass = utf8_to_wide_plain(pw.cstr()))) {
                xfree(w_host); xfree(w_path); xfree(w_hdrs); xfree(w_proxy); xfree(w_puser); xfree(w_ppass);
                return false;
            }
            if (cred.append(proxy->user) && cred.push(':') && cred.append(proxy->pass) &&
                b64_encode(cred.span(), cred_b64, 0)) {
                proxy_auth_hdr.append_str("Proxy-Authorization: Basic ");
                proxy_auth_hdr.append(cred_b64.span());
                proxy_auth_hdr.append_str("\r\n");
            }
        }
    }

    if (proxy_auth_hdr.n) {
        Bytes hdr;
        if (content_type_utf8.n) {
            if (!hdr.append_str("Content-Type: ") || !hdr.append(content_type_utf8) || !hdr.append_str("\r\n")) {
                xfree(w_host); xfree(w_path); xfree(w_hdrs); xfree(w_proxy); xfree(w_puser); xfree(w_ppass);
                return false;
            }
        }
        if (!hdr.append(proxy_auth_hdr.span())) {
            xfree(w_host); xfree(w_path); xfree(w_hdrs); xfree(w_proxy); xfree(w_puser); xfree(w_ppass);
            return false;
        }
        xfree(w_hdrs);
        w_hdrs = utf8_to_wide_plain(hdr.cstr(), &hdr_len);
        if (!w_hdrs) { xfree(w_host); xfree(w_path); xfree(w_proxy); xfree(w_puser); xfree(w_ppass); return false; }
    }

    static const WCHAR kAgent[] = {'N','E','K','a','l','k','a','n','/','1','.','1',0};
    static const WCHAR kPost[]  = {'P','O','S','T',0};

    HINTERNET hSession = 0;
    if (pmode == PROXY_MANUAL && w_proxy) {
        hSession = wh->Open(kAgent, 3u /*WINHTTP_ACCESS_TYPE_NAMED_PROXY*/, w_proxy, 0, 0);
    } else if (pmode == PROXY_NONE) {
        hSession = wh->Open(kAgent, 1u /*WINHTTP_ACCESS_TYPE_NO_PROXY*/, 0, 0, 0);
    } else {
        hSession = wh->Open(kAgent, 4u /*WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY*/, 0, 0, 0);
        if (!hSession) hSession = wh->Open(kAgent, 0u /*WINHTTP_ACCESS_TYPE_DEFAULT_PROXY*/, 0, 0, 0);
    }

    HINTERNET hConnect = 0;
    HINTERNET hRequest = 0;
    bool ok = false;

    if (hSession) {
        int tmo = timeout_ms ? (int)timeout_ms : 15000;
        wh->SetTimeouts(hSession, tmo < 5000 ? tmo : 5000, tmo, tmo, tmo);
        hConnect = wh->Connect(hSession, w_host, (INTERNET_PORT)port, 0);
    }
    if (hConnect) {
        DWORD flags = https ? 0x00800000u /*WINHTTP_FLAG_SECURE*/ : 0u;
        hRequest = wh->OpenRequest(hConnect, kPost, w_path, 0, 0, 0, flags);
    }
    if (hRequest) {
        if (w_puser && w_ppass) {
            wh->SetCredentials(hRequest, 1u /*WINHTTP_AUTH_TARGET_PROXY*/, 1u /*WINHTTP_AUTH_SCHEME_BASIC*/,
                               w_puser, w_ppass, 0);
        }
        BOOL sent = wh->SendRequest(hRequest, w_hdrs, (DWORD)hdr_len,
                                    body.n ? (void*)body.p : 0, (DWORD)body.n, (DWORD)body.n, 0);
        if (sent && wh->ReceiveResponse(hRequest, 0)) {
            DWORD code = 0;
            DWORD code_sz = sizeof(code);
            if (wh->QueryHeaders(hRequest, 19u | 0x20000000u /*STATUS_CODE | NUMBER*/, 0, &code, &code_sz, 0)) {
                status = (u32)code;
                ok = true;
                static const size_t kMaxHttpResp = 2u * 1024u * 1024u;
                for (;;) {
                    DWORD avail = 0;
                    if (!wh->QueryDataAvailable(hRequest, &avail)) { ok = false; break; }
                    if (avail == 0) break;
                    if (response.n + avail > kMaxHttpResp) { ok = false; break; }
                    size_t old = response.n;
                    if (!response.reserve(old + avail)) { ok = false; break; }
                    DWORD got = 0;
                    if (!wh->ReadData(hRequest, response.p + old, avail, &got)) { ok = false; break; }
                    if (got == 0) break;
                    response.n = old + got;
                    response.p[response.n] = 0;
                }
            }
        }
    }

    if (hRequest) wh->CloseHandle(hRequest);
    if (hConnect) wh->CloseHandle(hConnect);
    if (hSession) wh->CloseHandle(hSession);
    xfree(w_host);
    xfree(w_path);
    xfree(w_hdrs);
    xfree(w_proxy);
    xfree(w_puser);
    xfree(w_ppass);
    if (!ok) { status = 0; response.clear(); }
    return ok;
}

}  // namespace nek

extern "C" int __stdcall DllMain(void*, unsigned long, void*) { return 1; }
