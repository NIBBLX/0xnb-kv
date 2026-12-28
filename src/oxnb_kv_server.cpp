#include "oxnb/kv/engine.hpp"
#include "oxnb/kv/tls.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <limits>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <pthread.h>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace oxnb::kv;

namespace {

std::atomic<bool> g_running{true};
std::atomic<size_t> g_active_clients{0};

void handle_signal(int) {
    g_running.store(false, std::memory_order_relaxed);
}

int create_reuseport_listener(const std::string& host, uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (host.empty() || host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        return -1;
    }

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    if (::listen(fd, 4096) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

int create_unix_listener(const std::string& path) {
    if (path.empty() || path.size() >= sizeof(sockaddr_un::sun_path)) return -1;
    ::unlink(path.c_str());
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    ::chmod(path.c_str(), 0660);
    if (::listen(fd, 1024) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

struct ClientConn {
    int fd = -1;
    std::string in_buf;
    size_t in_off = 0;
    std::string out_buf;
    size_t out_off = 0;
    uint64_t last_active_ms = 0;
    ClientSessionState sess;
    bool epoll_out_armed = false;
    bool close_after_write = false;
#ifdef OXNB_ENABLE_TLS
    SSL* ssl = nullptr;
    bool tls_handshaked = false;
    bool tls_want_write = false;
    uint64_t accept_ms = 0;
#endif
};

static constexpr size_t kMaxClientInBuf = 64ULL * 1024ULL * 1024ULL;
static constexpr size_t kMaxClientOutBuf = 64ULL * 1024ULL * 1024ULL;
#ifdef OXNB_ENABLE_TLS
static constexpr uint64_t kTlsHandshakeTimeoutMs = 5000ULL;
#endif

void worker_loop(uint32_t worker_id,
                 uint32_t num_workers,
                 bool pin_cores,
                 const std::string& host,
                 uint16_t port,
                 uint16_t tls_port,
                 const std::string& unix_path,
                 size_t max_clients,
                 uint64_t idle_timeout_ms,
                 Engine* engine,
#ifdef OXNB_ENABLE_TLS
                 SSL_CTX* tls_server_ctx,
#endif
                 std::atomic<int>* startup_err) {
#ifdef __linux__
    if (pin_cores) {
        unsigned ncpu = std::thread::hardware_concurrency();
        if (ncpu > 0) {
            cpu_set_t cpuset;
            CPU_ZERO(&cpuset);
            CPU_SET(worker_id % ncpu, &cpuset);
            (void)::pthread_setaffinity_np(::pthread_self(), sizeof(cpu_set_t), &cpuset);
        }
    }
#else
    (void)pin_cores;
#endif
    int lfd = -1;
    if (port > 0) {
        lfd = create_reuseport_listener(host, port);
        if (lfd < 0) {
            startup_err->store(errno, std::memory_order_relaxed);
            g_running.store(false, std::memory_order_relaxed);
            return;
        }
    }

    int tlfd = -1;
#ifdef OXNB_ENABLE_TLS
    if (tls_port > 0 && tls_server_ctx != nullptr) {
        tlfd = create_reuseport_listener(host, tls_port);
        if (tlfd < 0) {
            if (lfd >= 0) ::close(lfd);
            startup_err->store(errno, std::memory_order_relaxed);
            g_running.store(false, std::memory_order_relaxed);
            return;
        }
    }
#else
    (void)tls_port;
#endif

    int ufd = -1;
    if (worker_id == 0 && !unix_path.empty()) {
        ufd = create_unix_listener(unix_path);
        if (ufd < 0) {
            if (tlfd >= 0) ::close(tlfd);
            if (lfd >= 0) ::close(lfd);
            startup_err->store(errno, std::memory_order_relaxed);
            g_running.store(false, std::memory_order_relaxed);
            return;
        }
    }

    int wfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int epfd = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0 || wfd < 0) {
        if (wfd >= 0) ::close(wfd);
        if (epfd >= 0) ::close(epfd);
        if (ufd >= 0) ::close(ufd);
        if (tlfd >= 0) ::close(tlfd);
        if (lfd >= 0) ::close(lfd);
        startup_err->store(errno, std::memory_order_relaxed);
        g_running.store(false, std::memory_order_relaxed);
        return;
    }

    auto add_listen = [&](int fd) {
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = fd;
        ::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
    };
    if (lfd >= 0) add_listen(lfd);
    if (tlfd >= 0) add_listen(tlfd);
    add_listen(wfd);
    if (ufd >= 0) add_listen(ufd);

    std::unordered_map<int, ClientConn> conns;
    std::vector<epoll_event> events(256);
    struct CmdSpan { uint32_t off; uint32_t len; };
    std::vector<std::string_view> flat_args;
    flat_args.reserve(1024);
    std::vector<CmdSpan> cmd_spans;
    cmd_spans.reserve(128);
    uint64_t last_expire_ms = now_ms();

    auto close_conn = [&](int cfd) {
        auto it = conns.find(cfd);
        if (it != conns.end()) {
#ifdef OXNB_ENABLE_TLS
            if (it->second.ssl) {
                SSL_shutdown(it->second.ssl);
                SSL_free(it->second.ssl);
                it->second.ssl = nullptr;
            }
#endif
            engine->unregister_client(it->second.sess.mailbox);
            conns.erase(it);
            g_active_clients.fetch_sub(1, std::memory_order_relaxed);
        }
        ::epoll_ctl(epfd, EPOLL_CTL_DEL, cfd, nullptr);
        ::close(cfd);
    };

    auto update_epoll = [&](ClientConn& c) {
        bool want_out = (c.out_off < c.out_buf.size());
#ifdef OXNB_ENABLE_TLS
        if (c.ssl && c.tls_want_write) want_out = true;
#endif
        if (want_out == c.epoll_out_armed) return; // Zero redundant epoll_ctl syscalls!
        c.epoll_out_armed = want_out;
        epoll_event cev{};
        cev.events = EPOLLIN | EPOLLRDHUP | (want_out ? EPOLLOUT : 0U);
        cev.data.fd = c.fd;
        ::epoll_ctl(epfd, EPOLL_CTL_MOD, c.fd, &cev);
    };

    auto flush_out = [&](ClientConn& c) -> bool {
#ifdef OXNB_ENABLE_TLS
        if (c.ssl) {
            if (!c.tls_handshaked) return true;
            c.tls_want_write = false;
            while (c.out_off < c.out_buf.size()) {
                int chunk = static_cast<int>(std::min<size_t>(c.out_buf.size() - c.out_off, 16384ULL));
                int w = SSL_write(c.ssl, c.out_buf.data() + c.out_off, chunk);
                if (w > 0) {
                    c.out_off += static_cast<size_t>(w);
                } else {
                    int e = SSL_get_error(c.ssl, w);
                    if (e == SSL_ERROR_WANT_WRITE) { c.tls_want_write = true; return true; }
                    if (e == SSL_ERROR_WANT_READ) { return true; }
                    return false;
                }
            }
            c.out_buf.clear();
            c.out_off = 0;
            return !c.close_after_write;
        }
#endif
        while (c.out_off < c.out_buf.size()) {
            iovec iov{};
            iov.iov_base = const_cast<char*>(c.out_buf.data() + c.out_off);
            iov.iov_len  = c.out_buf.size() - c.out_off;
            msghdr msg{};
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            ssize_t w = ::sendmsg(c.fd, &msg, MSG_NOSIGNAL);
            if (w > 0) {
                c.out_off += static_cast<size_t>(w);
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return true;
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else {
                return false;
            }
        }
        c.out_buf.clear();
        c.out_off = 0;
        return !c.close_after_write;
    };

#ifdef OXNB_ENABLE_TLS
    // Returns: 1 = handshake complete, 0 = in progress, -1 = fatal error
    auto step_tls_handshake = [&](ClientConn& c) -> int {
        c.tls_want_write = false;
        int rc = SSL_accept(c.ssl);
        if (rc == 1) {
            c.tls_handshaked = true;
            c.last_active_ms = now_ms();
            return 1;
        }
        int e = SSL_get_error(c.ssl, rc);
        if (e == SSL_ERROR_WANT_READ) return 0;
        if (e == SSL_ERROR_WANT_WRITE) { c.tls_want_write = true; return 0; }
        return -1;
    };
#endif

    auto accept_from = [&](int listen_fd, bool is_tcp, bool is_tls) {
        (void)is_tls;
        while (true) {
            int cfd = ::accept4(listen_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                break;
            }
            size_t cur_clients = g_active_clients.fetch_add(1, std::memory_order_relaxed);
            if (cur_clients >= max_clients) {
                g_active_clients.fetch_sub(1, std::memory_order_relaxed);
                if (!is_tls) {
                    static constexpr char kMaxCliErr[] = "-ERR max number of clients reached\r\n";
                    ssize_t w = ::send(cfd, kMaxCliErr, sizeof(kMaxCliErr) - 1, MSG_NOSIGNAL);
                    (void)w;
                }
                ::close(cfd);
                continue;
            }
            if (is_tcp) {
                int nodelay = 1;
                ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            }
            ClientConn cc;
            cc.fd = cfd;
            cc.in_buf.reserve(65536);
            cc.out_buf.reserve(65536);
            cc.last_active_ms = now_ms();
            cc.sess.authed = !engine->auth_required();
            cc.sess.mailbox = engine->register_client(wfd);
#ifdef OXNB_ENABLE_TLS
            if (is_tls && tls_server_ctx != nullptr) {
                cc.ssl = SSL_new(tls_server_ctx);
                if (!cc.ssl || SSL_set_fd(cc.ssl, cfd) != 1) {
                    if (cc.ssl) SSL_free(cc.ssl);
                    engine->unregister_client(cc.sess.mailbox);
                    g_active_clients.fetch_sub(1, std::memory_order_relaxed);
                    ::close(cfd);
                    continue;
                }
                cc.accept_ms = cc.last_active_ms;
                cc.tls_handshaked = false;
            }
#endif
            conns.emplace(cfd, std::move(cc));

            epoll_event cev{};
            cev.events = EPOLLIN | EPOLLRDHUP;
            cev.data.fd = cfd;
            ::epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &cev);
        }
    };

    while (g_running.load(std::memory_order_relaxed)) {
        int nfds = ::epoll_wait(epfd, events.data(), static_cast<int>(events.size()), 50);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (int i = 0; i < nfds; ++i) {
            int fd = events[i].data.fd;
            uint32_t evf = events[i].events;

            if (lfd >= 0 && fd == lfd) {
                accept_from(lfd, true, false);
                continue;
            }
            if (tlfd >= 0 && fd == tlfd) {
                accept_from(tlfd, true, true);
                continue;
            }
            if (ufd >= 0 && fd == ufd) {
                accept_from(ufd, false, false);
                continue;
            }
            if (fd == wfd) {
                uint64_t val = 0;
                while (::read(wfd, &val, sizeof(val)) > 0) {}
                std::vector<int> to_close;
                for (auto& [cfd, c] : conns) {
                    c.sess.mailbox->drain_into(c.out_buf);
                    if (c.out_buf.size() - c.out_off > kMaxClientOutBuf) {
                        to_close.push_back(cfd);
                        continue;
                    }
                    if (c.out_off < c.out_buf.size()) {
                        if (!flush_out(c)) to_close.push_back(cfd);
                        else update_epoll(c);
                    }
                }
                for (int cfd : to_close) close_conn(cfd);
                continue;
            }

            auto it = conns.find(fd);
            if (it == conns.end()) continue;
            ClientConn& c = it->second;

            if (evf & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                if (!(evf & EPOLLIN)) {
                    close_conn(fd);
                    continue;
                }
            }

#ifdef OXNB_ENABLE_TLS
            if (c.ssl && !c.tls_handshaked) {
                int hs = step_tls_handshake(c);
                if (hs < 0) {
                    close_conn(fd);
                    continue;
                }
                if (hs == 0) {
                    update_epoll(c);
                    continue;
                }
                // Handshake just completed; fall through to read any pipelined data!
                evf |= EPOLLIN;
            }
#endif

            if (evf & EPOLLIN) {
                bool closed = false;
                while (true) {
                    const size_t live_bytes = c.in_buf.size() - c.in_off;
                    if (live_bytes >= kMaxClientInBuf) {
                        RespWriter::append_error(c.out_buf, "ERR max request buffer exceeded");
                        c.close_after_write = true;
                        break;
                    }
                    const size_t cur_sz = c.in_buf.size();
                    const size_t max_read = std::min<size_t>(65536ULL, kMaxClientInBuf - live_bytes);
                    c.in_buf.resize(cur_sz + max_read);
#ifdef OXNB_ENABLE_TLS
                    if (c.ssl) {
                        int r = SSL_read(c.ssl, c.in_buf.data() + cur_sz, static_cast<int>(max_read));
                        if (r > 0) {
                            c.in_buf.resize(cur_sz + static_cast<size_t>(r));
                            c.last_active_ms = now_ms();
                            continue;  // Drain all buffered OpenSSL records (prevents SSL_pending epoll hang)
                        }
                        c.in_buf.resize(cur_sz);
                        int e = SSL_get_error(c.ssl, r);
                        if (e == SSL_ERROR_WANT_READ) break;
                        if (e == SSL_ERROR_WANT_WRITE) { c.tls_want_write = true; break; }
                        closed = true;
                        break;
                    }
#endif
                    ssize_t r = ::recv(fd, c.in_buf.data() + cur_sz, max_read, 0);
                    if (r > 0) {
                        c.in_buf.resize(cur_sz + static_cast<size_t>(r));
                        c.last_active_ms = now_ms();
                    } else if (r == 0) {
                        c.in_buf.resize(cur_sz);
                        closed = true;
                        break;
                    } else {
                        c.in_buf.resize(cur_sz);
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        closed = true;
                        break;
                    }
                }

                const size_t start_off = c.in_off;
                while (!c.close_after_write && c.in_off < c.in_buf.size()) {
                    flat_args.clear();
                    cmd_spans.clear();
                    while (cmd_spans.size() < 128 && c.in_off < c.in_buf.size()) {
                        size_t arg_cnt = 0;
                        size_t consumed = 0;
                        uint32_t arg_off = static_cast<uint32_t>(flat_args.size());
                        auto st = RespParser::parse_one_append(c.in_buf.data() + c.in_off,
                                                               c.in_buf.size() - c.in_off,
                                                               flat_args, arg_cnt, consumed);
                        if (st == RespParseStatus::Incomplete) break;
                        if (st == RespParseStatus::Error) {
                            RespWriter::append_error(c.out_buf, "ERR Protocol error: malformed RESP request");
                            c.close_after_write = true;
                            break;
                        }
                        c.in_off += consumed;
                        if (arg_cnt > 0) {
                            cmd_spans.push_back(CmdSpan{arg_off, static_cast<uint32_t>(arg_cnt)});
                        }
                    }
                    if (cmd_spans.empty()) break;
                    for (size_t bi = 0; bi < cmd_spans.size(); ++bi) {
                        if (bi + 4 < cmd_spans.size() && cmd_spans[bi + 4].len >= 2) {
                            engine->prefetch_key(flat_args[cmd_spans[bi + 4].off + 1]);
                        }
                        auto sp = std::span<const std::string_view>(
                            flat_args.data() + cmd_spans[bi].off, cmd_spans[bi].len);
                        bool keep = engine->execute_resp(sp, c.sess, c.out_buf);
                        if (!keep) {
                            c.close_after_write = true;
                            break;
                        }
                    }
                    if (cmd_spans.size() < 128) break;
                }
                if (c.in_off > start_off) {
                    engine->flush_wal_batch();
                }
                if (c.in_off == c.in_buf.size()) {
                    c.in_buf.clear();
                    c.in_off = 0;
                } else if (c.in_off >= 65536ULL) {
                    c.in_buf.erase(0, c.in_off);
                    c.in_off = 0;
                }

                c.sess.mailbox->drain_into(c.out_buf);
                if (c.out_buf.size() - c.out_off > kMaxClientOutBuf || !flush_out(c) || closed) {
                    close_conn(fd);
                    continue;
                }
                update_epoll(c);
            } else if (evf & EPOLLOUT) {
                c.sess.mailbox->drain_into(c.out_buf);
                if (!flush_out(c)) {
                    close_conn(fd);
                    continue;
                }
                update_epoll(c);
            }
        }

        uint64_t tnow = now_ms();
        if (tnow - last_expire_ms >= 100) {
            engine->active_expire_tick_worker(worker_id, num_workers, 20);
            std::vector<int> stale_fds;
            for (const auto& [cfd, cc] : conns) {
#ifdef OXNB_ENABLE_TLS
                if (cc.ssl && !cc.tls_handshaked && tnow >= cc.accept_ms &&
                    (tnow - cc.accept_ms) >= kTlsHandshakeTimeoutMs) {
                    stale_fds.push_back(cfd);
                    continue;
                }
#endif
                if (idle_timeout_ms > 0 && tnow >= cc.last_active_ms &&
                    (tnow - cc.last_active_ms) >= idle_timeout_ms) {
                    stale_fds.push_back(cfd);
                }
            }
            for (int cfd : stale_fds) close_conn(cfd);
            last_expire_ms = tnow;
        }
    }

    for (auto& [cfd, cc] : conns) {
#ifdef OXNB_ENABLE_TLS
        if (cc.ssl) {
            SSL_shutdown(cc.ssl);
            SSL_free(cc.ssl);
            cc.ssl = nullptr;
        }
#endif
        engine->unregister_client(cc.sess.mailbox);
        g_active_clients.fetch_sub(1, std::memory_order_relaxed);
        ::close(cfd);
    }
    ::close(wfd);
    ::close(epfd);
    if (ufd >= 0) {
        ::close(ufd);
        ::unlink(unix_path.c_str());
    }
    if (tlfd >= 0) ::close(tlfd);
    if (lfd >= 0) ::close(lfd);
}

void replica_sync_loop(const std::string& master_host,
                       uint16_t master_port,
                       const std::string& master_auth,
                       Engine* engine
#ifdef OXNB_ENABLE_TLS
                       , SSL_CTX* tls_client_ctx
#endif
                       ) {
    std::string last_repl_id;
    uint64_t last_repl_offset = 0;
    while (g_running.load(std::memory_order_relaxed)) {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { std::this_thread::sleep_for(std::chrono::milliseconds(200)); continue; }
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(master_port);
        if (::inet_pton(AF_INET, master_host.c_str(), &addr.sin_addr) != 1 ||
            ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            continue;
        }
        timeval tv{}; tv.tv_sec = 0; tv.tv_usec = 200000;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

#ifdef OXNB_ENABLE_TLS
        SSL* ssl = nullptr;
        if (tls_client_ctx != nullptr) {
            ssl = SSL_new(tls_client_ctx);
            if (!ssl || SSL_set_fd(ssl, fd) != 1 || SSL_connect(ssl) != 1) {
                if (ssl) SSL_free(ssl);
                ::close(fd);
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                continue;
            }
        }
#endif

        auto close_repl = [&]() {
#ifdef OXNB_ENABLE_TLS
            if (ssl) {
                SSL_shutdown(ssl);
                SSL_free(ssl);
                ssl = nullptr;
            }
#endif
            ::close(fd);
        };

        auto send_all = [&](const std::string& s) -> bool {
            size_t off = 0;
            while (off < s.size()) {
#ifdef OXNB_ENABLE_TLS
                if (ssl) {
                    int w = SSL_write(ssl, s.data() + off, static_cast<int>(s.size() - off));
                    if (w <= 0) return false;
                    off += static_cast<size_t>(w);
                    continue;
                }
#endif
                ssize_t w = ::send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
                if (w <= 0) return false;
                off += static_cast<size_t>(w);
            }
            return true;
        };

        std::string init_req;
        if (!master_auth.empty()) {
            RespWriter::append_array_hdr(init_req, 3);
            RespWriter::append_bulk(init_req, "AUTH");
            RespWriter::append_bulk(init_req, "default");
            RespWriter::append_bulk(init_req, master_auth);
        }
        if (!last_repl_id.empty()) {
            RespWriter::append_array_hdr(init_req, 3);
            RespWriter::append_bulk(init_req, "PSYNC");
            RespWriter::append_bulk(init_req, last_repl_id);
            RespWriter::append_bulk(init_req, std::to_string(last_repl_offset));
        } else {
            RespWriter::append_array_hdr(init_req, 1);
            RespWriter::append_bulk(init_req, "REPLSYNC");
        }
        if (!send_all(init_req)) { close_repl(); continue; }

        std::string buf;
        char tmp[65536];
        ClientSessionState rsess;
        rsess.authed = true;
        rsess.is_repl_client = true;
        rsess.acl_perms = kAclAll;
        std::vector<std::string_view> rargs;
        std::string discard_out;

        while (g_running.load(std::memory_order_relaxed)) {
            ssize_t r = 0;
#ifdef OXNB_ENABLE_TLS
            if (ssl) {
                r = SSL_read(ssl, tmp, static_cast<int>(sizeof(tmp)));
                if (r <= 0) {
                    int e = SSL_get_error(ssl, static_cast<int>(r));
                    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
                    if (e == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
                    break;
                }
            } else
#endif
            {
                r = ::recv(fd, tmp, sizeof(tmp), 0);
                if (r == 0) break;
                if (r < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                    break;
                }
            }
            if (r > 0) {
                buf.append(tmp, static_cast<size_t>(r));
                size_t off = 0;
                while (off < buf.size()) {
                    if (buf[off] == '+' || buf[off] == '-') {
                        size_t eol = buf.find("\r\n", off);
                        if (eol == std::string::npos) break;
                        std::string_view line(buf.data() + off + 1, eol - (off + 1));
                        if (line.starts_with("FULLRESYNC ") || line.starts_with("CONTINUE ")) {
                            size_t sp1 = line.find(' ');
                            size_t sp2 = (sp1 != std::string_view::npos) ? line.find(' ', sp1 + 1) : std::string_view::npos;
                            if (sp1 != std::string_view::npos && sp2 != std::string_view::npos) {
                                last_repl_id = std::string(line.substr(sp1 + 1, sp2 - sp1 - 1));
                                uint64_t parsed_off = 0;
                                auto off_sv = line.substr(sp2 + 1);
                                auto [pp, ec] = std::from_chars(off_sv.data(), off_sv.data() + off_sv.size(), parsed_off);
                                if (ec == std::errc{} && pp == off_sv.data() + off_sv.size()) {
                                    last_repl_offset = parsed_off;
                                }
                            }
                        }
                        off = eol + 2;
                        continue;
                    }
                    size_t consumed = 0;
                    auto st = RespParser::parse_one(buf.data() + off, buf.size() - off, rargs, consumed);
                    if (st == RespParseStatus::Incomplete) break;
                    if (st == RespParseStatus::Error) { off = buf.size(); break; }
                    off += consumed;
                    if (!rargs.empty()) {
                        last_repl_offset += consumed;
                        discard_out.clear();
                        engine->execute_resp(rargs, rsess, discard_out);
                    }
                }
                if (off > 0) {
                    engine->flush_wal_batch();
                    buf.erase(0, off);
                }
            }
        }
        close_repl();
    }
}

template <typename T>
bool parse_strict_uint(std::string_view s, T& out, T min_v, T max_v) noexcept {
    if (s.empty()) return false;
    uint64_t val = 0;
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || p != s.data() + s.size()) return false;
    if (val < static_cast<uint64_t>(min_v) || val > static_cast<uint64_t>(max_v)) return false;
    out = static_cast<T>(val);
    return true;
}

bool parse_mem_arg(const std::string& s, size_t& out) {
    if (s.empty()) return false;
    uint64_t val = 0;
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || p == s.data()) return false;
    std::string unit(p, static_cast<size_t>((s.data() + s.size()) - p));
    for (auto& ch : unit) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    uint64_t mult = 1;
    if (unit.empty() || unit == "b") mult = 1;
    else if (unit == "k" || unit == "kb") mult = 1024ULL;
    else if (unit == "m" || unit == "mb") mult = 1024ULL * 1024ULL;
    else if (unit == "g" || unit == "gb") mult = 1024ULL * 1024ULL * 1024ULL;
    else return false;
    if (val > std::numeric_limits<size_t>::max() / mult) return false;
    out = static_cast<size_t>(val * mult);
    return true;
}

void print_usage() {
    std::cout << "0xNB-KV v4.2.0 — Pure C++20 Thread-per-Core RESP2/RESP3 KV Engine\n"
              << "Usage: oxnb_kv_server [options]\n"
              << "  --host <ip>               Bind IP (default: 127.0.0.1)\n"
              << "  --port <port>             Plaintext TCP port, 0=disable (default: 6379)\n"
              << "  --tls-port <port>         TLS 1.3 TCP port (requires build with make TLS=1)\n"
              << "  --tls-cert <file>         Server TLS certificate chain (PEM)\n"
              << "  --tls-key <file>          Server TLS private key (PEM)\n"
              << "  --tls-ca <file>           Trusted CA certificate for mTLS / replication (PEM)\n"
              << "  --tls-auth-clients yes|no Enforce mutual TLS (mTLS) client certificates (default: no)\n"
              << "  --tls-allow-12            Allow TLS 1.2 clients (default: strict TLS 1.3 only)\n"
              << "  --tls-replication         Use TLS 1.3 for outgoing Primary<->Replica link\n"
              << "  --tls-client-cert <file>  Optional client cert for mTLS replication\n"
              << "  --tls-client-key <file>   Optional client key for mTLS replication\n"
              << "  --unixsocket <path>       Optional Unix domain socket path\n"
              << "  --threads <n>             Worker threads / shards (default: hardware_concurrency)\n"
              << "  --maxclients <n>          Maximum concurrent client connections (default: 10000)\n"
              << "  --timeout <sec>           Close idle clients after N seconds, 0=off (default: 300)\n"
              << "  --maxmemory <size>        Memory limit, e.g. 512MB, 4GB (default: 0 = unlimited)\n"
              << "  --policy <p>              allkeys-lru | volatile-lru | allkeys-lfu | volatile-lfu | noeviction\n"
              << "  --requirepass <pw>        Password for AUTH (or OXNB_KV_PASS env)\n"
              << "  --data-dir <dir>          Directory for fork-less snapshots & WAL\n"
              << "  --wal                     Enable CRC32 Write-Ahead Log\n"
              << "  --wal-fsync               Group-commit fsync() WAL per batch (strict durability)\n"
              << "  --replicaof <ip> <p>      Run as live read-only replica of primary server\n"
              << "  --masterauth <pw>         Password to authenticate to primary server\n"
              << "  --shards <n>              Explicit shard count (default: 1 for 1T, threads*8 for multi-core)\n"
              << "  --no-pin-cores            Disable Linux CPU core affinity pinning\n"
              << "  --quiet                   Suppress startup banner\n";
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::string host = "127.0.0.1";
    uint16_t port = 6379;
    TlsConfig tls_cfg;
    std::string unix_path;
    uint32_t threads = std::max(1U, std::thread::hardware_concurrency());
    uint32_t explicit_shards = 0;
    bool pin_cores = true;
    size_t max_clients = 10000;
    uint64_t idle_timeout_sec = 300;
    bool quiet = false;
    std::string master_auth;

    EngineConfig cfg;
    if (const char* env_pw = std::getenv("OXNB_KV_PASS")) {
        cfg.requirepass = env_pw;
    }

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--help" || a == "-h") { print_usage(); return 0; }
        else if (a == "--quiet") { quiet = true; }
        else if (a == "--no-pin-cores") { pin_cores = false; }
        else if (a == "--tls-allow-12") { tls_cfg.allow_tls12 = true; }
        else if (a == "--tls-replication") { tls_cfg.tls_replication = true; }
        else if (a == "--tls-port" && i + 1 < argc) {
            if (!parse_strict_uint<uint16_t>(argv[++i], tls_cfg.tls_port, 1, 65535)) {
                std::cerr << "Invalid --tls-port (expected 1..65535)\n"; return 1;
            }
        }
        else if (a == "--tls-cert" && i + 1 < argc) { tls_cfg.cert_file = argv[++i]; }
        else if (a == "--tls-key" && i + 1 < argc) { tls_cfg.key_file = argv[++i]; }
        else if (a == "--tls-ca" && i + 1 < argc) { tls_cfg.ca_file = argv[++i]; }
        else if (a == "--tls-client-cert" && i + 1 < argc) { tls_cfg.client_cert_file = argv[++i]; }
        else if (a == "--tls-client-key" && i + 1 < argc) { tls_cfg.client_key_file = argv[++i]; }
        else if (a == "--tls-auth-clients" && i + 1 < argc) {
            std::string v = argv[++i];
            if (v == "yes" || v == "true" || v == "1") tls_cfg.auth_clients = true;
            else if (v == "no" || v == "false" || v == "0") tls_cfg.auth_clients = false;
            else { std::cerr << "Invalid --tls-auth-clients (expected yes|no)\n"; return 1; }
        }
        else if (a == "--shards" && i + 1 < argc) {
            if (!parse_strict_uint<uint32_t>(argv[++i], explicit_shards, 1, 1024)) {
                std::cerr << "Invalid --shards (expected 1..1024)\n"; return 1;
            }
        }
        else if (a == "--wal") { cfg.enable_wal = true; }
        else if (a == "--wal-fsync") { cfg.enable_wal = true; cfg.wal_fsync = true; cfg.wal_group_commit = true; }
        else if (a == "--masterauth" && i + 1 < argc) { master_auth = argv[++i]; }
        else if (a == "--replicaof" && i + 2 < argc) {
            cfg.is_replica = true;
            cfg.replica_host = argv[++i];
            if (!parse_strict_uint<uint16_t>(argv[++i], cfg.replica_port, 1, 65535)) {
                std::cerr << "Invalid --replicaof port (expected 1..65535)\n"; return 1;
            }
        }
        else if (a == "--host" && i + 1 < argc) { host = argv[++i]; }
        else if (a == "--port" && i + 1 < argc) {
            if (!parse_strict_uint<uint16_t>(argv[++i], port, 0, 65535)) {
                std::cerr << "Invalid --port (expected 0..65535)\n"; return 1;
            }
        }
        else if (a == "--unixsocket" && i + 1 < argc) { unix_path = argv[++i]; }
        else if (a == "--threads" && i + 1 < argc) {
            if (!parse_strict_uint<uint32_t>(argv[++i], threads, 1, 256)) {
                std::cerr << "Invalid --threads (expected 1..256)\n"; return 1;
            }
        }
        else if (a == "--maxclients" && i + 1 < argc) {
            if (!parse_strict_uint<size_t>(argv[++i], max_clients, 1, 1000000)) {
                std::cerr << "Invalid --maxclients (expected 1..1000000)\n"; return 1;
            }
        }
        else if (a == "--timeout" && i + 1 < argc) {
            if (!parse_strict_uint<uint64_t>(argv[++i], idle_timeout_sec, 0, 2592000)) {
                std::cerr << "Invalid --timeout (expected 0..2592000)\n"; return 1;
            }
        }
        else if (a == "--maxmemory" && i + 1 < argc) {
            if (!parse_mem_arg(argv[++i], cfg.max_memory_bytes)) {
                std::cerr << "Invalid --maxmemory value\n"; return 1;
            }
        }
        else if (a == "--requirepass" && i + 1 < argc) { cfg.requirepass = argv[++i]; }
        else if (a == "--data-dir" && i + 1 < argc) { cfg.data_dir = argv[++i]; }
        else if (a == "--policy" && i + 1 < argc) {
            std::string p = argv[++i];
            if (p == "allkeys-lru") cfg.eviction_policy = EvictionPolicy::AllKeysLRU;
            else if (p == "volatile-lru") cfg.eviction_policy = EvictionPolicy::VolatileLRU;
            else if (p == "allkeys-lfu") cfg.eviction_policy = EvictionPolicy::AllKeysLFU;
            else if (p == "volatile-lfu") cfg.eviction_policy = EvictionPolicy::VolatileLFU;
            else if (p == "noeviction") cfg.eviction_policy = EvictionPolicy::NoEviction;
            else { std::cerr << "Invalid --policy: " << p << "\n"; return 1; }
        } else {
            std::cerr << "Unknown or incomplete option: " << a << "\n";
            return 1;
        }
    }

    if (port == 0 && tls_cfg.tls_port == 0 && unix_path.empty()) {
        std::cerr << "At least one of --port, --tls-port, or --unixsocket must be enabled\n";
        return 1;
    }

#ifdef OXNB_ENABLE_TLS
    TlsContext tls_ctx;
    if (tls_cfg.tls_port > 0) {
        std::string tls_err;
        if (!tls_ctx.init_server(tls_cfg, tls_err)) {
            std::cerr << "[0xNB-KV TLS] " << tls_err << "\n";
            return 1;
        }
    }
    if (cfg.is_replica && tls_cfg.tls_replication) {
        std::string tls_err;
        if (!tls_ctx.init_client(tls_cfg, tls_err)) {
            std::cerr << "[0xNB-KV TLS] " << tls_err << "\n";
            return 1;
        }
    }
#else
    if (tls_cfg.tls_port > 0 || tls_cfg.tls_replication) {
        std::cerr << "[0xNB-KV] TLS flags require building with `make TLS=1`\n";
        return 1;
    }
#endif

    if (!cfg.data_dir.empty()) {
        ::mkdir(cfg.data_dir.c_str(), 0755);
    }
    if (explicit_shards > 0) {
        cfg.num_shards = explicit_shards;
    } else if (threads == 1) {
        cfg.num_shards = 1;
    } else {
        cfg.num_shards = std::min<uint32_t>(threads * 8U, 256U);
    }
    cfg.single_threaded = (threads == 1 && cfg.num_shards == 1 && !cfg.is_replica);

    Engine engine(cfg);

    if (!quiet) {
        std::cout << "[0xNB-KV v4.2.0] Listening on "
                  << (port > 0 ? (host + ":" + std::to_string(port)) : "plaintext:OFF")
                  << (tls_cfg.tls_port > 0 ? (" + tls:" + host + ":" + std::to_string(tls_cfg.tls_port) +
                                              (tls_cfg.auth_clients ? "(mTLS-1.3)" : "(TLS-1.3)")) : "")
                  << (unix_path.empty() ? "" : (" + unix:" + unix_path))
                  << " | threads=" << threads
                  << " | shards=" << cfg.num_shards
                  << " | simd=" << (OXNB_KV_HAS_AVX2 ? "AVX2" : "Scalar")
                  << " | auth=" << (engine.auth_required() ? "ON" : "OFF")
                  << " | wal_fsync=" << (cfg.wal_fsync ? "ON" : "OFF")
                  << " | keys_loaded=" << engine.dbsize() << std::endl;
    }

    std::atomic<int> startup_err{0};
    std::vector<std::thread> workers;
    workers.reserve(threads);
    uint64_t idle_timeout_ms = idle_timeout_sec * 1000ULL;
    for (uint32_t t = 0; t < threads; ++t) {
        workers.emplace_back(worker_loop, t, threads, pin_cores, host, port, tls_cfg.tls_port,
                             unix_path, max_clients, idle_timeout_ms, &engine,
#ifdef OXNB_ENABLE_TLS
                             tls_ctx.server_ctx(),
#endif
                             &startup_err);
    }
    std::thread repl_thread;
    if (cfg.is_replica) {
        repl_thread = std::thread(replica_sync_loop, cfg.replica_host, cfg.replica_port, master_auth, &engine
#ifdef OXNB_ENABLE_TLS
                                  , tls_cfg.tls_replication ? tls_ctx.client_ctx() : nullptr
#endif
        );
    }
    for (auto& w : workers) w.join();
    if (repl_thread.joinable()) repl_thread.join();

    if (startup_err.load() != 0) {
        std::cerr << "[0xNB-KV] Failed to bind/listen (errno=" << startup_err.load() << ")\n";
        return 1;
    }

    if (!cfg.data_dir.empty()) {
        engine.save_all();
    }
    return 0;
}
