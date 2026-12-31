// NEKalkan — слой над ОС для Linux и macOS (POSIX libc + сокеты для HTTP/TSA).
#include "plat.h"
#include "codec.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef NEK_GUARD_HEAP
#include <sys/mman.h>
#endif

namespace nek {

#ifdef NEK_GUARD_HEAP
struct GuardHdr { void* base; size_t total; size_t n; };
static long g_live = 0;

static size_t page_size() {
    long p = sysconf(_SC_PAGESIZE);
    return p > 0 ? (size_t)p : 4096u;
}

void* plat_alloc(size_t n) {
    size_t kPage = page_size();
    size_t body = (n + sizeof(GuardHdr) + 15) & ~(size_t)15;
    size_t pages = (body + kPage - 1) / kPage * kPage;
    char* base = (char*)mmap(0, pages + kPage, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (base == MAP_FAILED) return 0;
    mprotect(base + pages, kPage, PROT_NONE);
    size_t user_off = pages - ((n + 15) & ~(size_t)15);
    char* user = base + user_off;
    GuardHdr* h = (GuardHdr*)(user - sizeof(GuardHdr));
    h->base = base;
    h->total = pages + kPage;
    h->n = n;
    __atomic_fetch_add(&g_live, 1, __ATOMIC_RELAXED);
    return user;
}
void plat_free(void* p) {
    if (!p) return;
    GuardHdr* h = (GuardHdr*)((char*)p - sizeof(GuardHdr));
    __atomic_fetch_sub(&g_live, 1, __ATOMIC_RELAXED);
    munmap(h->base, h->total);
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
void* plat_alloc(size_t n) { return malloc(n ? n : 1); }
void* plat_realloc(void* p, size_t n) { return realloc(p, n ? n : 1); }
void plat_free(void* p) { free(p); }
#endif

bool plat_random(void* buf, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    u8* p = (u8*)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t r = read(fd, p + done, n - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) { close(fd); return false; }
        done += (size_t)r;
    }
    close(fd);
    return true;
}

i64 plat_unix_time() {
    return (i64)time(0);
}

i64 plat_local_offset(i64 unix_utc) {
    time_t t = (time_t)unix_utc;
    struct tm loc;
    if (!localtime_r(&t, &loc)) return 0;
    return (i64)loc.tm_gmtoff;
}

bool plat_read_file(const char* path, Bytes& out) {
    out.clear();
    if (!path || !path[0]) return false;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size >= 0x7FFFFFF0LL) {
        close(fd);
        return false;
    }
    size_t size = (size_t)st.st_size;
    if (!out.reserve(size)) { close(fd); return false; }
    size_t done = 0;
    while (done < size) {
        ssize_t r = read(fd, out.p + done, size - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            out.clear();
            return false;
        }
        if (r == 0) break;
        done += (size_t)r;
    }
    close(fd);
    if (done != size) { out.clear(); return false; }
    out.n = size;
    if (out.p) out.p[out.n] = 0;
    return true;
}

bool plat_write_file(const char* path, Span data) {
    if (!path || !path[0]) return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    size_t done = 0;
    while (done < data.n) {
        ssize_t w = write(fd, data.p + done, data.n - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (w == 0) { close(fd); return false; }
        done += (size_t)w;
    }
    close(fd);
    return true;
}

bool plat_file_exists(const char* path) {
    if (!path || !path[0]) return false;
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

void plat_debug(const char*) {}

bool plat_acp_from_wide(const u16* w, size_t n, Bytes& out) {
    return utf16_to_utf8(w, n, out);
}

bool plat_acp_to_wide(Span in, Vec<u16>& out) {
    return utf8_to_utf16(in, out);
}

// ---- HTTP/1.0 POST по POSIX-сокетам (для RFC 3161 TSA http://tsp.pki.gov.kz:80) ----------------

namespace {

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

static bool parse_http_url(Span url, Bytes& host, u16& port, Bytes& path) {
    while (url.n && (url.p[0] == ' ' || url.p[0] == '\t' || url.p[0] == '\r' || url.p[0] == '\n')) { url.p++; url.n--; }
    while (url.n && (url.p[url.n - 1] == ' ' || url.p[url.n - 1] == '\t' || url.p[url.n - 1] == '\r' || url.p[url.n - 1] == '\n')) url.n--;
    if (!ascii_ieq_prefix(url, "http://")) return false;
    port = 80;
    url.p += 7; url.n -= 7;

    size_t auth_end = url.n;
    for (size_t i = 0; i < url.n; ++i) {
        u8 c = url.p[i];
        if (c == '/' || c == '?' || c == '#') { auth_end = i; break; }
        if (c <= 0x20 || c == 0x7F) return false;
    }
    if (auth_end == 0) return false;
    Span auth(url.p, auth_end);
    Span rest(url.p + auth_end, url.n - auth_end);
    for (size_t i = 0; i < rest.n; ++i) if (rest.p[i] == '#') { rest.n = i; break; }
    path.clear();
    if (rest.n == 0) { if (!path.append_str("/")) return false; }
    else if (rest.p[0] == '/') { if (!path.append(rest)) return false; }
    else { if (!path.push('/') || !path.append(rest)) return false; }

    host.clear();
    Span port_s;
    if (auth.p[0] == '[') {
        size_t close = 0;
        for (size_t i = 1; i < auth.n; ++i) if (auth.p[i] == ']') { close = i; break; }
        if (close <= 1 || !host.append(auth.p + 1, close - 1)) return false;
        if (close + 1 < auth.n) {
            if (auth.p[close + 1] != ':') return false;
            port_s = Span(auth.p + close + 2, auth.n - close - 2);
        }
    } else {
        size_t colon = auth.n;
        for (size_t i = 0; i < auth.n; ++i) {
            if (auth.p[i] == ':') { if (colon != auth.n) return false; colon = i; }
        }
        if (colon == 0 || !host.append(auth.p, colon)) return false;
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

static void append_u64(Bytes& b, u64 v) {
    char tmp[24];
    int k = 0;
    if (!v) tmp[k++] = '0';
    while (v) { tmp[k++] = (char)('0' + v % 10); v /= 10; }
    while (k) b.push((u8)tmp[--k]);
}

}  // namespace

bool plat_http_post(Span url_utf8, Span content_type_utf8, Span body, const HttpProxy* proxy,
                    u32 timeout_ms, u32& status, Bytes& response) {
    status = 0;
    response.clear();

    Bytes host, path;
    u16 port = 80;
    if (!parse_http_url(url_utf8, host, port, path)) return false;

    Bytes conn_host, conn_port;
    bool via_proxy = (proxy && proxy->mode == PROXY_MANUAL && proxy->addr.n > 0);
    if (via_proxy) {
        size_t colon = proxy->addr.n;
        for (size_t i = 0; i < proxy->addr.n; ++i) if (proxy->addr.p[i] == ':') { colon = i; break; }
        if (!conn_host.append(proxy->addr.p, colon)) return false;
        if (colon < proxy->addr.n) {
            if (!conn_port.append(proxy->addr.p + colon + 1, proxy->addr.n - colon - 1)) return false;
        } else if (proxy->port.n) {
            if (!conn_port.append(proxy->port)) return false;
        } else {
            if (!conn_port.append_str("8080")) return false;
        }
    } else {
        if (!conn_host.append(host.span())) return false;
        append_u64(conn_port, port);
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = 0;
    if (getaddrinfo(conn_host.cstr(), conn_port.cstr(), &hints, &res) != 0 || !res) return false;

    int fd = -1;
    u32 tmo = timeout_ms ? timeout_ms : 15000u;
    struct timeval tv;
    tv.tv_sec = (time_t)(tmo / 1000u);
    tv.tv_usec = (suseconds_t)((tmo % 1000u) * 1000u);

    for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return false;

    Bytes req;
    req.append_str("POST ");
    if (via_proxy) {
        req.append_str("http://");
        req.append(host.span());
        if (port != 80) { req.push(':'); append_u64(req, port); }
        req.append(path.span());
    } else {
        req.append(path.span());
    }
    req.append_str(" HTTP/1.0\r\nHost: ");
    req.append(host.span());
    if (port != 80) { req.push(':'); append_u64(req, port); }
    req.append_str("\r\nUser-Agent: NEKalkan/1.1\r\n");
    if (content_type_utf8.n) {
        req.append_str("Content-Type: ");
        req.append(content_type_utf8);
        req.append_str("\r\n");
    }
    if (via_proxy && proxy->auth && proxy->user.n) {
        Bytes cred, cred_b64;
        cred.append(proxy->user); cred.push(':'); cred.append(proxy->pass);
        if (b64_encode(cred.span(), cred_b64, 0)) {
            req.append_str("Proxy-Authorization: Basic ");
            req.append(cred_b64.span());
            req.append_str("\r\n");
        }
    }
    req.append_str("Content-Length: ");
    append_u64(req, body.n);
    req.append_str("\r\nConnection: close\r\n\r\n");
    if (!req.append(body)) { close(fd); return false; }

    size_t sent = 0;
    while (sent < req.n) {
        ssize_t w = send(fd, req.p + sent, req.n - sent, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (w == 0) { close(fd); return false; }
        sent += (size_t)w;
    }

    Bytes raw;
    static const size_t kMaxHttpResp = 2u * 1024u * 1024u;
    u8 buf[4096];
    for (;;) {
        ssize_t r = recv(fd, buf, sizeof(buf), 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) break;
        if (raw.n + (size_t)r > kMaxHttpResp || !raw.append(buf, (size_t)r)) {
            close(fd);
            return false;
        }
    }
    close(fd);

    // Ищем конец заголовков \r\n\r\n
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3 < raw.n; ++i) {
        if (raw.p[i] == '\r' && raw.p[i + 1] == '\n' && raw.p[i + 2] == '\r' && raw.p[i + 3] == '\n') {
            hdr_end = i + 4;
            break;
        }
    }
    if (!hdr_end) return false;

    // Строка статуса: HTTP/1.x 200 ...
    size_t sp = 0;
    while (sp < hdr_end && raw.p[sp] != ' ' && raw.p[sp] != '\r') ++sp;
    while (sp < hdr_end && raw.p[sp] == ' ') ++sp;
    u32 code = 0;
    int digits = 0;
    while (sp < hdr_end && raw.p[sp] >= '0' && raw.p[sp] <= '9' && digits < 3) {
        code = code * 10 + (u32)(raw.p[sp] - '0');
        ++sp; ++digits;
    }
    if (digits != 3) return false;

    status = code;
    if (!response.append(raw.p + hdr_end, raw.n - hdr_end)) { status = 0; return false; }
    return true;
}

}  // namespace nek
