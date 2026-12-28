#pragma once
#include <cstdint>
#include <string>

#ifdef OXNB_ENABLE_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

namespace oxnb::kv {

struct TlsConfig {
    uint16_t tls_port = 0;
    std::string cert_file;
    std::string key_file;
    std::string ca_file;
    bool auth_clients = false;     // Mutual TLS (mTLS)
    bool allow_tls12 = false;      // Strict TLS 1.3 by default
    bool tls_replication = false;  // Encrypt Primary<->Replica link
    std::string client_cert_file;  // Optional client cert for mTLS replication
    std::string client_key_file;   // Optional client key for mTLS replication
};

#ifdef OXNB_ENABLE_TLS

class TlsContext {
public:
    TlsContext() = default;
    ~TlsContext() {
        if (server_ctx_) SSL_CTX_free(server_ctx_);
        if (client_ctx_) SSL_CTX_free(client_ctx_);
    }

    TlsContext(const TlsContext&) = delete;
    TlsContext& operator=(const TlsContext&) = delete;

    static std::string last_openssl_error() {
        unsigned long e = ERR_get_error();
        if (e == 0) return "unknown OpenSSL error";
        char buf[256];
        ERR_error_string_n(e, buf, sizeof(buf));
        return std::string(buf);
    }

    bool init_server(const TlsConfig& cfg, std::string& err) {
        if (cfg.cert_file.empty() || cfg.key_file.empty()) {
            err = "TLS enabled (--tls-port) but --tls-cert or --tls-key missing";
            return false;
        }
        server_ctx_ = SSL_CTX_new(TLS_server_method());
        if (!server_ctx_) {
            err = "SSL_CTX_new(server) failed: " + last_openssl_error();
            return false;
        }

        // Security hardening: strict TLS 1.3 minimum (unless --tls-allow-12), no compression, no renegotiation
        int min_ver = cfg.allow_tls12 ? TLS1_2_VERSION : TLS1_3_VERSION;
        if (SSL_CTX_set_min_proto_version(server_ctx_, min_ver) != 1) {
            err = "SSL_CTX_set_min_proto_version failed: " + last_openssl_error();
            return false;
        }
        SSL_CTX_set_options(server_ctx_,
                            SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE);
        SSL_CTX_set_mode(server_ctx_,
                         SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

        if (SSL_CTX_use_certificate_chain_file(server_ctx_, cfg.cert_file.c_str()) != 1) {
            err = "Failed to load --tls-cert: " + last_openssl_error();
            return false;
        }
        if (SSL_CTX_use_PrivateKey_file(server_ctx_, cfg.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            err = "Failed to load --tls-key: " + last_openssl_error();
            return false;
        }
        if (SSL_CTX_check_private_key(server_ctx_) != 1) {
            err = "TLS certificate and private key do not match: " + last_openssl_error();
            return false;
        }

        if (cfg.auth_clients) {
            if (cfg.ca_file.empty()) {
                err = "mTLS (--tls-auth-clients yes) requires --tls-ca <ca.crt>";
                return false;
            }
            if (SSL_CTX_load_verify_locations(server_ctx_, cfg.ca_file.c_str(), nullptr) != 1) {
                err = "Failed to load --tls-ca: " + last_openssl_error();
                return false;
            }
            SSL_CTX_set_verify(server_ctx_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
            SSL_CTX_set_verify_depth(server_ctx_, 4);
        }
        return true;
    }

    bool init_client(const TlsConfig& cfg, std::string& err) {
        client_ctx_ = SSL_CTX_new(TLS_client_method());
        if (!client_ctx_) {
            err = "SSL_CTX_new(client) failed: " + last_openssl_error();
            return false;
        }
        int min_ver = cfg.allow_tls12 ? TLS1_2_VERSION : TLS1_3_VERSION;
        if (SSL_CTX_set_min_proto_version(client_ctx_, min_ver) != 1) {
            err = "SSL_CTX_set_min_proto_version(client) failed: " + last_openssl_error();
            return false;
        }
        SSL_CTX_set_options(client_ctx_, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);

        if (!cfg.ca_file.empty()) {
            if (SSL_CTX_load_verify_locations(client_ctx_, cfg.ca_file.c_str(), nullptr) != 1) {
                err = "Failed to load --tls-ca for replication: " + last_openssl_error();
                return false;
            }
            SSL_CTX_set_verify(client_ctx_, SSL_VERIFY_PEER, nullptr);
        } else {
            SSL_CTX_set_verify(client_ctx_, SSL_VERIFY_NONE, nullptr);
        }

        const std::string& ccert = !cfg.client_cert_file.empty() ? cfg.client_cert_file : cfg.cert_file;
        const std::string& ckey = !cfg.client_key_file.empty() ? cfg.client_key_file : cfg.key_file;
        if (!ccert.empty() && !ckey.empty()) {
            if (SSL_CTX_use_certificate_chain_file(client_ctx_, ccert.c_str()) != 1 ||
                SSL_CTX_use_PrivateKey_file(client_ctx_, ckey.c_str(), SSL_FILETYPE_PEM) != 1 ||
                SSL_CTX_check_private_key(client_ctx_) != 1) {
                err = "Failed to load client mTLS cert/key: " + last_openssl_error();
                return false;
            }
        }
        return true;
    }

    SSL_CTX* server_ctx() const { return server_ctx_; }
    SSL_CTX* client_ctx() const { return client_ctx_; }

private:
    SSL_CTX* server_ctx_ = nullptr;
    SSL_CTX* client_ctx_ = nullptr;
};

#endif  // OXNB_ENABLE_TLS

}  // namespace oxnb::kv
