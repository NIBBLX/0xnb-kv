#include "oxnb/kv/engine.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string>
#include <sys/epoll.h>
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
    if (::listen(fd, 1024) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

struct ClientConn {
    int fd = -1;
    std::string in_buf;
    std::string out_buf;
    size_t out_off = 0;
    ClientSessionState sess;
    bool close_after_write = false;
};

static constexpr size_t kMaxClientInBuf = 64ULL * 1024ULL * 1024ULL;

void worker_loop(uint32_t worker_id,
                 const std::string& host,
                 uint16_t port,
                 const std::string& unix_path,
                 Engine* engine,
                 std::atomic<int>* startup_err) {
    int lfd = create_reuseport_listener(host, port);
    if (lfd < 0) {
        startup_err->store(errno, std::memory_order_relaxed);
        return;
    }

    int ufd = -1;
    if (worker_id == 0 && !unix_path.empty()) {
        ufd = create_unix_listener(unix_path);
        if (ufd < 0) {
            ::close(lfd);
            startup_err->store(errno, std::memory_order_relaxed);
            return;
        }
    }

    int wfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int epfd = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0 || wfd < 0) {
        if (wfd >= 0) ::close(wfd);
        if (epfd >= 0) ::close(epfd);
        if (ufd >= 0) ::close(ufd);
        ::close(lfd);
        startup_err->store(errno, std::memory_order_relaxed);
        return;
    }

    auto add_listen = [&](int fd) {
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = fd;
        ::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
    };
    add_listen(lfd);
    add_listen(wfd);
    if (ufd >= 0) add_listen(ufd);

    std::unordered_map<int, ClientConn> conns;
    std::vector<epoll_event> events(256);
    std::vector<std::string_view> args;
    char recv_tmp[65536];
    uint64_t last_expire_ms = now_ms();

    auto close_conn = [&](int cfd) {
        auto it = conns.find(cfd);
        if (it != conns.end()) {
            engine->unregister_client(it->second.sess.mailbox);
            conns.erase(it);
        }
        ::epoll_ctl(epfd, EPOLL_CTL_DEL, cfd, nullptr);
        ::close(cfd);
    };

    auto update_epoll = [&](ClientConn& c) {
        epoll_event cev{};
        cev.events = EPOLLIN | EPOLLRDHUP;
        if (c.out_off < c.out_buf.size()) cev.events |= EPOLLOUT;
        cev.data.fd = c.fd;
        ::epoll_ctl(epfd, EPOLL_CTL_MOD, c.fd, &cev);
    };

    auto flush_out = [&](ClientConn& c) -> bool {
        while (c.out_off < c.out_buf.size()) {
            ssize_t w = ::send(c.fd, c.out_buf.data() + c.out_off,
                               c.out_buf.size() - c.out_off, MSG_NOSIGNAL);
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

    auto accept_from = [&](int listen_fd, bool is_tcp) {
        while (true) {
            int cfd = ::accept4(listen_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                break;
            }
            if (is_tcp) {
                int nodelay = 1;
                ::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            }
            ClientConn cc;
            cc.fd = cfd;
            cc.sess.authed = !engine->auth_required();
            cc.sess.mailbox = engine->register_client(wfd);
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

            if (fd == lfd) {
                accept_from(lfd, true);
                continue;
            }
            if (ufd >= 0 && fd == ufd) {
                accept_from(ufd, false);
                continue;
            }
            if (fd == wfd) {
                uint64_t val = 0;
                while (::read(wfd, &val, sizeof(val)) > 0) {}
                std::vector<int> to_close;
                for (auto& [cfd, c] : conns) {
                    c.sess.mailbox->drain_into(c.out_buf);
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

            if (evf & EPOLLIN) {
                bool closed = false;
                while (true) {
                    ssize_t r = ::recv(fd, recv_tmp, sizeof(recv_tmp), 0);
                    if (r > 0) {
                        if (c.in_buf.size() + static_cast<size_t>(r) > kMaxClientInBuf) {
                            RespWriter::append_error(c.out_buf, "ERR max request buffer exceeded");
                            c.close_after_write = true;
                            break;
                        }
                        c.in_buf.append(recv_tmp, static_cast<size_t>(r));
                    } else if (r == 0) {
                        closed = true;
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        closed = true;
                        break;
                    }
                }

                size_t offset = 0;
                while (!c.close_after_write && offset < c.in_buf.size()) {
                    size_t consumed = 0;
                    auto st = RespParser::parse_one(c.in_buf.data() + offset,
                                                    c.in_buf.size() - offset,
                                                    args, consumed);
                    if (st == RespParseStatus::Incomplete) break;
                    if (st == RespParseStatus::Error) {
                        RespWriter::append_error(c.out_buf, "ERR Protocol error: malformed RESP request");
                        c.close_after_write = true;
                        break;
                    }
                    offset += consumed;
                    if (!args.empty()) {
                        bool keep = engine->execute_resp(args, c.sess, c.out_buf);
                        if (!keep) {
                            c.close_after_write = true;
                            break;
                        }
                    }
                }
                if (offset > 0) c.in_buf.erase(0, offset);

                c.sess.mailbox->drain_into(c.out_buf);
                if (!flush_out(c) || closed) {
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
            engine->active_expire_tick(worker_id, 20);
            last_expire_ms = tnow;
        }
    }

    for (auto& [cfd, cc] : conns) {
        engine->unregister_client(cc.sess.mailbox);
        ::close(cfd);
    }
    ::close(wfd);
    ::close(epfd);
    if (ufd >= 0) {
        ::close(ufd);
        ::unlink(unix_path.c_str());
    }
    ::close(lfd);
}

size_t parse_mem_arg(const std::string& s) {
    if (s.empty()) return 0;
    char* end = nullptr;
    unsigned long long val = std::strtoull(s.c_str(), &end, 10);
    if (end == s.c_str()) return 0;
    std::string unit(end);
    for (auto& ch : unit) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (unit == "k" || unit == "kb") return static_cast<size_t>(val) * 1024ULL;
    if (unit == "m" || unit == "mb") return static_cast<size_t>(val) * 1024ULL * 1024ULL;
    if (unit == "g" || unit == "gb") return static_cast<size_t>(val) * 1024ULL * 1024ULL * 1024ULL;
    return static_cast<size_t>(val);
}

void print_usage() {
    std::cout << "0xNB-KV v1.0.0 — Pure C++20 Thread-per-Core RESP2/RESP3 KV Engine\n"
              << "Usage: oxnb_kv_server [options]\n"
              << "  --host <ip>          Bind IP (default: 127.0.0.1)\n"
              << "  --port <port>        TCP port (default: 6379)\n"
              << "  --unixsocket <path>  Optional Unix domain socket path\n"
              << "  --threads <n>        Worker threads / shards (default: hardware_concurrency)\n"
              << "  --maxmemory <size>   Memory limit, e.g. 512MB, 4GB (default: 0 = unlimited)\n"
              << "  --policy <p>         allkeys-lru | volatile-lru | allkeys-lfu | volatile-lfu | noeviction\n"
              << "  --requirepass <pw>   Password for AUTH (or OXNB_KV_PASS env)\n"
              << "  --data-dir <dir>     Directory for fork-less snapshots & WAL\n"
              << "  --wal                Enable CRC32 Write-Ahead Log\n"
              << "  --quiet              Suppress startup banner\n";
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::string host = "127.0.0.1";
    uint16_t port = 6379;
    std::string unix_path;
    uint32_t threads = std::max(1U, std::thread::hardware_concurrency());
    bool quiet = false;

    EngineConfig cfg;
    if (const char* env_pw = std::getenv("OXNB_KV_PASS")) {
        cfg.requirepass = env_pw;
    }

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--help" || a == "-h") { print_usage(); return 0; }
        else if (a == "--quiet") { quiet = true; }
        else if (a == "--wal") { cfg.enable_wal = true; }
        else if (a == "--host" && i + 1 < argc) { host = argv[++i]; }
        else if (a == "--port" && i + 1 < argc) { port = static_cast<uint16_t>(std::atoi(argv[++i])); }
        else if (a == "--unixsocket" && i + 1 < argc) { unix_path = argv[++i]; }
        else if (a == "--threads" && i + 1 < argc) { threads = static_cast<uint32_t>(std::max(1, std::atoi(argv[++i]))); }
        else if (a == "--maxmemory" && i + 1 < argc) { cfg.max_memory_bytes = parse_mem_arg(argv[++i]); }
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

    if (!cfg.data_dir.empty()) {
        ::mkdir(cfg.data_dir.c_str(), 0755);
    }
    cfg.num_shards = threads;

    Engine engine(cfg);

    if (!quiet) {
        std::cout << "[0xNB-KV v1.0.0] Listening on " << host << ":" << port
                  << (unix_path.empty() ? "" : (" + unix:" + unix_path))
                  << " | shards=" << threads
                  << " | simd=" << (OXNB_KV_HAS_AVX2 ? "AVX2" : "Scalar")
                  << " | auth=" << (engine.auth_required() ? "ON" : "OFF")
                  << " | keys_loaded=" << engine.dbsize() << std::endl;
    }

    std::atomic<int> startup_err{0};
    std::vector<std::thread> workers;
    workers.reserve(threads);
    for (uint32_t t = 0; t < threads; ++t) {
        workers.emplace_back(worker_loop, t, host, port, unix_path, &engine, &startup_err);
    }
    for (auto& w : workers) w.join();

    if (startup_err.load() != 0) {
        std::cerr << "[0xNB-KV] Failed to bind/listen (errno=" << startup_err.load() << ")\n";
        return 1;
    }

    if (!cfg.data_dir.empty()) {
        engine.save_all();
    }
    return 0;
}
